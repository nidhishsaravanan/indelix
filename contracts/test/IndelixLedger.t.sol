// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {IndelixLedger} from "../src/IndelixLedger.sol";

contract IndelixLedgerTest is Test {
    IndelixLedger ledger;

    address admin = address(this);
    address signer = address(0xA11CE);
    address watchtower = address(0x7A7C4);
    address auditor = address(0xA0D17);
    address stranger = address(0xBEEF);

    bytes32 constant NODE = keccak256("victim-01");
    bytes32 constant GENESIS = keccak256("genesis");
    uint32 constant MAX_SILENCE = 5;
    uint32 constant MAX_SKEW = 10;

    event Anchored(bytes32 indexed nodeId, uint64 indexed epoch, bytes32 merkleRoot, uint32 count, bytes32 chainHash, uint64 hostTsSec);
    event TamperReceipt(bytes32 indexed nodeId, uint64 indexed epoch, bytes32 receiptLeaf, uint8 kind);
    event ClockSkew(bytes32 indexed nodeId, uint64 indexed epoch, uint64 hostTsSec, uint64 blockTs);
    event SilenceBreach(bytes32 indexed nodeId, uint64 lastSeen, uint64 detectedAt, address reporter);
    event SilenceEnded(bytes32 indexed nodeId, uint64 silentSince, uint64 resumedAt);
    event CorrelationAlert(bytes32 indexed nodeId, uint64 epoch, bytes32 evidenceHash, string kind);
    event NodeReset(bytes32 indexed nodeId, bytes32 newGenesisCommit);
    event AuditorAttested(bytes32 indexed nodeId, uint64 epoch, bytes32 chainHash, address auditor);

    function setUp() public {
        vm.warp(1_763_628_000);
        ledger = new IndelixLedger();
        ledger.setWatchtower(watchtower, true);
        ledger.setAuditor(auditor, true);
        ledger.registerNode(NODE, signer, GENESIS, bytes32(0), keccak256("agent"), MAX_SILENCE, MAX_SKEW);
    }

    // ───────── helpers ─────────
    function _empty() internal pure returns (bytes32[] memory l, uint8[] memory k) {
        l = new bytes32[](0);
        k = new uint8[](0);
    }

    function _anchor(uint64 epoch, bytes32 root) internal returns (bytes32 chainHash) {
        IndelixLedger.Node memory n = ledger.getNode(NODE);
        (bytes32[] memory l, uint8[] memory k) = _empty();
        vm.prank(signer);
        ledger.anchorWithReceipts(NODE, epoch, root, 3, n.lastChainHash, uint64(vm.getBlockTimestamp()), l, k);
        chainHash = keccak256(abi.encode(n.lastChainHash, NODE, epoch, root, uint32(3)));
    }

    // ───────── acceptance tests (§11) ─────────
    function test_HappyPathEmptyReceipts() public {
        bytes32 root = keccak256("root1");
        bytes32 expected = keccak256(abi.encode(bytes32(0), NODE, uint64(1), root, uint32(3)));
        (bytes32[] memory l, uint8[] memory k) = _empty();
        vm.expectEmit(true, true, false, true);
        emit Anchored(NODE, 1, root, 3, expected, uint64(vm.getBlockTimestamp()));
        vm.prank(signer);
        ledger.anchorWithReceipts(NODE, 1, root, 3, bytes32(0), uint64(vm.getBlockTimestamp()), l, k);

        IndelixLedger.Node memory n = ledger.getNode(NODE);
        assertEq(n.lastEpoch, 1);
        assertEq(n.lastChainHash, expected);
        IndelixLedger.Epoch memory e = ledger.getEpoch(NODE, 1);
        assertEq(e.merkleRoot, root);
        assertEq(e.blockTs, uint64(vm.getBlockTimestamp()));
    }

    function test_HappyPathTwoReceiptsEmitsTwoTamperReceipts() public {
        bytes32[] memory l = new bytes32[](2);
        uint8[] memory k = new uint8[](2);
        l[0] = keccak256("r1");
        l[1] = keccak256("r2");
        k[0] = 1; // LOG_DELETE
        k[1] = 6; // LOGGER_KILL
        vm.expectEmit(true, true, false, true);
        emit TamperReceipt(NODE, 1, l[0], 1);
        vm.expectEmit(true, true, false, true);
        emit TamperReceipt(NODE, 1, l[1], 6);
        vm.prank(signer);
        ledger.anchorWithReceipts(NODE, 1, keccak256("root"), 2, bytes32(0), uint64(vm.getBlockTimestamp()), l, k);
    }

    function test_RevertMismatchedArrayLengths() public {
        bytes32[] memory l = new bytes32[](2);
        uint8[] memory k = new uint8[](1);
        vm.prank(signer);
        vm.expectRevert(IndelixLedger.BadReceipts.selector);
        ledger.anchorWithReceipts(NODE, 1, keccak256("root"), 2, bytes32(0), uint64(vm.getBlockTimestamp()), l, k);
    }

    function test_RevertTooManyReceipts() public {
        bytes32[] memory l = new bytes32[](33);
        uint8[] memory k = new uint8[](33);
        vm.prank(signer);
        vm.expectRevert(IndelixLedger.BadReceipts.selector);
        ledger.anchorWithReceipts(NODE, 1, keccak256("root"), 33, bytes32(0), uint64(vm.getBlockTimestamp()), l, k);
    }

    function test_RevertWrongSigner() public {
        (bytes32[] memory l, uint8[] memory k) = _empty();
        vm.prank(stranger);
        vm.expectRevert(IndelixLedger.NotSigner.selector);
        ledger.anchorWithReceipts(NODE, 1, keccak256("root"), 1, bytes32(0), uint64(vm.getBlockTimestamp()), l, k);
    }

    function test_RevertSkippedEpoch() public {
        (bytes32[] memory l, uint8[] memory k) = _empty();
        vm.prank(signer);
        vm.expectRevert(abi.encodeWithSelector(IndelixLedger.BadEpoch.selector, uint64(1), uint64(2)));
        ledger.anchorWithReceipts(NODE, 2, keccak256("root"), 1, bytes32(0), uint64(vm.getBlockTimestamp()), l, k);
    }

    function test_RevertRewriteOfAnchoredEpoch() public {
        _anchor(1, keccak256("honest"));
        (bytes32[] memory l, uint8[] memory k) = _empty();
        vm.prank(signer);
        vm.expectRevert(abi.encodeWithSelector(IndelixLedger.BadEpoch.selector, uint64(2), uint64(1)));
        ledger.anchorWithReceipts(NODE, 1, keccak256("forged"), 1, bytes32(0), uint64(vm.getBlockTimestamp()), l, k);
    }

    function test_RevertWrongPrevChainHash() public {
        _anchor(1, keccak256("r1"));
        (bytes32[] memory l, uint8[] memory k) = _empty();
        vm.prank(signer);
        vm.expectRevert(IndelixLedger.BadPrevChainHash.selector);
        ledger.anchorWithReceipts(NODE, 2, keccak256("r2"), 1, keccak256("fork"), uint64(vm.getBlockTimestamp()), l, k);
    }

    function test_RevertEarlyFlagSilence() public {
        vm.warp(vm.getBlockTimestamp() + MAX_SILENCE); // exactly at the deadline → still not silent
        vm.prank(stranger);
        vm.expectRevert();
        ledger.flagSilence(NODE);
    }

    function test_LateFlagSilenceWorksFromRandomAddress() public {
        _anchor(1, keccak256("r1"));
        uint64 lastSeen = uint64(vm.getBlockTimestamp());
        vm.warp(vm.getBlockTimestamp() + MAX_SILENCE + 1);
        vm.expectEmit(true, false, false, true);
        emit SilenceBreach(NODE, lastSeen, uint64(vm.getBlockTimestamp()), stranger);
        vm.prank(stranger);
        ledger.flagSilence(NODE);
        assertTrue(ledger.getNode(NODE).silent);

        vm.prank(stranger);
        vm.expectRevert(IndelixLedger.AlreadySilent.selector);
        ledger.flagSilence(NODE);
    }

    function test_AnchorAfterSilenceEmitsSilenceEnded() public {
        _anchor(1, keccak256("r1"));
        uint64 lastSeen = uint64(vm.getBlockTimestamp());
        vm.warp(vm.getBlockTimestamp() + 20);
        ledger.flagSilence(NODE);
        vm.expectEmit(true, false, false, true);
        emit SilenceEnded(NODE, lastSeen, uint64(vm.getBlockTimestamp()));
        _anchor(2, keccak256("r2"));
        assertFalse(ledger.getNode(NODE).silent);
    }

    /// Regression for the ms/s unit bug: a correct hostTsSec within maxSkew must NOT emit ClockSkew.
    function test_NoClockSkewWithinMaxSkew() public {
        (bytes32[] memory l, uint8[] memory k) = _empty();
        vm.recordLogs();
        vm.prank(signer);
        ledger.anchorWithReceipts(NODE, 1, keccak256("r"), 1, bytes32(0), uint64(vm.getBlockTimestamp()) - MAX_SKEW, l, k);
        bytes32 skewSig = keccak256("ClockSkew(bytes32,uint64,uint64,uint64)");
        assertEq(_countLogs(skewSig), 0);
    }

    function test_MillisecondHostTsWouldEmitClockSkew() public {
        (bytes32[] memory l, uint8[] memory k) = _empty();
        uint64 ms = uint64(vm.getBlockTimestamp()) * 1000;
        vm.expectEmit(true, true, false, true);
        emit ClockSkew(NODE, 1, ms, uint64(vm.getBlockTimestamp()));
        vm.prank(signer);
        ledger.anchorWithReceipts(NODE, 1, keccak256("r"), 1, bytes32(0), ms, l, k);
    }

    function test_SkewAboveMaxEmitsClockSkew() public {
        (bytes32[] memory l, uint8[] memory k) = _empty();
        uint64 hostTs = uint64(vm.getBlockTimestamp()) - 3600; // a08: clock set back one hour
        vm.expectEmit(true, true, false, true);
        emit ClockSkew(NODE, 1, hostTs, uint64(vm.getBlockTimestamp()));
        vm.prank(signer);
        ledger.anchorWithReceipts(NODE, 1, keccak256("r"), 1, bytes32(0), hostTs, l, k);
    }

    function test_AttestMatchAndMismatch() public {
        bytes32 ch = _anchor(1, keccak256("r1"));
        vm.expectEmit(true, false, false, true);
        emit AuditorAttested(NODE, 1, ch, auditor);
        vm.prank(auditor);
        ledger.attest(NODE, 1, ch);

        vm.prank(auditor);
        vm.expectRevert(IndelixLedger.AttestMismatch.selector);
        ledger.attest(NODE, 1, keccak256("wrong"));

        vm.prank(stranger);
        vm.expectRevert(IndelixLedger.NotAuditor.selector);
        ledger.attest(NODE, 1, ch);
    }

    // ───────── additional coverage ─────────
    function test_CorrelationOnlyWatchtower() public {
        vm.prank(stranger);
        vm.expectRevert(IndelixLedger.NotWatchtower.selector);
        ledger.flagCorrelation(NODE, keccak256("ev"), 1, "GHOST_SESSION");

        vm.expectEmit(true, false, false, true);
        emit CorrelationAlert(NODE, 1, keccak256("ev"), "GHOST_SESSION");
        vm.prank(watchtower);
        ledger.flagCorrelation(NODE, keccak256("ev"), 1, "GHOST_SESSION");
    }

    function test_ResetContinuesChainAndIsPublic() public {
        bytes32 ch1 = _anchor(1, keccak256("r1"));
        bytes32 g2 = keccak256("genesis-2");
        vm.expectEmit(true, false, false, true);
        emit NodeReset(NODE, g2);
        ledger.resetNode(NODE, signer, g2, bytes32(0), keccak256("agent"));
        assertEq(ledger.eraStart(NODE, g2), 2);
        IndelixLedger.Node memory n = ledger.getNode(NODE);
        assertEq(n.lastEpoch, 1);
        assertEq(n.lastChainHash, ch1);
        _anchor(2, keccak256("r2"));
    }

    function test_OnlyAdminRegisters() public {
        vm.prank(stranger);
        vm.expectRevert(IndelixLedger.NotAdmin.selector);
        ledger.registerNode(keccak256("x"), signer, GENESIS, bytes32(0), bytes32(0), 5, 10);
        vm.expectRevert(IndelixLedger.NodeExists.selector);
        ledger.registerNode(NODE, signer, GENESIS, bytes32(0), bytes32(0), 5, 10);
    }

    function test_EpochRange() public {
        _anchor(1, keccak256("r1"));
        _anchor(2, keccak256("r2"));
        IndelixLedger.Epoch[] memory r = ledger.getEpochRange(NODE, 1, 2);
        assertEq(r.length, 2);
        assertEq(r[1].merkleRoot, keccak256("r2"));
        vm.expectRevert(IndelixLedger.BadRange.selector);
        ledger.getEpochRange(NODE, 1, 301);
    }

    function test_PqSealRange() public {
        _anchor(1, keccak256("r1"));
        vm.prank(signer);
        ledger.submitPqSeal(NODE, 1, 1, keccak256("sig"));
        vm.prank(signer);
        vm.expectRevert(IndelixLedger.BadRange.selector);
        ledger.submitPqSeal(NODE, 1, 5, keccak256("sig"));
    }

    function _countLogs(bytes32 topic0) internal returns (uint256 c) {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics.length > 0 && logs[i].topics[0] == topic0) c++;
        }
    }
}

import {Vm} from "forge-std/Vm.sol";
