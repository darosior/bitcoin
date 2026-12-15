#!/usr/bin/env python3
# Copyright (c) The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test the Tripwire soft fork demo.

Taproot leaf version 0xc4 follows the Tapscript rules. Spending the output keyed by the Tripwire key (on
regtest that of the secret SHA256("Tripwire/regtest")) trips the wire: while the tripwire_trip BIP9
deployment (bit 2, threshold 1, period 144 on regtest) is STARTED, a block signals it if and only if it
spends that output. Once it is active, every block rejects spends through 0xc4. So it does once the
tripwire_lockdown BIP9 deployment (bit 4), which miners signal like any other, is active.
"""

from test_framework.blocktools import (
    COINBASE_MATURITY,
    add_witness_commitment,
    create_block,
    create_coinbase,
)
from test_framework.key import (
    compute_xonly_pubkey,
    generate_privkey,
    sign_schnorr,
    tweak_add_privkey,
)
from test_framework.messages import (
    CBlock,
    CBlockHeader,
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    from_hex,
    sha256,
)
from test_framework.script import (
    CScript,
    LEAF_VERSION_TAPSCRIPT,
    OP_1,
    OP_CHECKSIG,
    SIGHASH_DEFAULT,
    TaprootSignatureHash,
    taproot_construct,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)
from test_framework.wallet import MiniWallet

LEAF_VERSION_TRIPWIRE = 0xc4
TRIPWIRE_SECRET = sha256(b"Tripwire/regtest")
TRIPWIRE_KEY = compute_xonly_pubkey(TRIPWIRE_SECRET)[0]
TRIGGER_SPK = CScript([OP_1, TRIPWIRE_KEY])
VERSIONBITS_TOP_BITS = 0x20000000
TRIP_BIT = 2
TRIP_SIGNAL = VERSIONBITS_TOP_BITS | (1 << TRIP_BIT)
PERIOD = 144
LOCKDOWN_BIT = 4
NO_TIMEOUT = 0x7fffffffffffffff
AMOUNT = 100_000
FEE = 1_000

ERR_TRIPPED = "Leaf version 0xc4 is disabled since the Tripwire tripped"
ERR_SIG = "Invalid Schnorr signature"


class TripwireTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 4
        self.setup_clean_chain = True
        # node0 and node1 are connected.
        # node2 stays apart until it syncs node0's chain under -assumevalid.
        # node3 enables Miner Lockdown and stays apart.
        self.extra_args = [[], [], [], [f"-vbparams=tripwire_lockdown:0:{NO_TIMEOUT}"]]

    def setup_network(self):
        self.setup_nodes()
        self.connect_nodes(0, 1)

    def sync01(self):
        self.sync_all(self.nodes[0:2])

    # Coins and spends

    def fund(self, node, wallet, spk):
        """Confirm an output to spk and return it as a coin."""
        sent = wallet.send_to(from_node=node, scriptPubKey=spk, amount=AMOUNT)
        return {"outpoint": COutPoint(int(sent["txid"], 16), sent["sent_vout"]), "txout": CTxOut(AMOUNT, spk)}

    def tap_coin(self, node, wallet):
        """An output with key path, a 0xc0 leaf and a 0xc4 leaf, all for the same key."""
        sec = generate_privkey()
        pub = compute_xonly_pubkey(sec)[0]
        tap = taproot_construct(pub, [
            ("c0", CScript([pub, OP_CHECKSIG]), LEAF_VERSION_TAPSCRIPT),
            ("c4", CScript([pub, OP_CHECKSIG]), LEAF_VERSION_TRIPWIRE),
        ])
        coin = self.fund(node, wallet, tap.scriptPubKey)
        coin.update(sec=sec, tap=tap)
        return coin

    def trigger_coin(self, node, wallet):
        return self.fund(node, wallet, TRIGGER_SPK)

    def spend(self, coin, path, *, bad_sig=False):
        """Spend a coin through path: "trigger", "key", or a leaf name. Returns (tx, coin of its output)."""
        child = {"sec": generate_privkey()}
        child["tap"] = taproot_construct(compute_xonly_pubkey(child["sec"])[0])
        tx = CTransaction()
        tx.vin = [CTxIn(coin["outpoint"])]
        tx.vout = [CTxOut(coin["txout"].nValue - FEE, child["tap"].scriptPubKey)]
        spent = [coin["txout"]]
        if path == "trigger":
            sig = sign_schnorr(TRIPWIRE_SECRET, TaprootSignatureHash(tx, spent, SIGHASH_DEFAULT, 0))
            stack = [sig]
        elif path == "key":
            sig = sign_schnorr(tweak_add_privkey(coin["sec"], coin["tap"].tweak), TaprootSignatureHash(tx, spent, SIGHASH_DEFAULT, 0))
            stack = [sig]
        else:
            tap = coin["tap"]
            leaf = tap.leaves[path]
            sighash = TaprootSignatureHash(tx, spent, SIGHASH_DEFAULT, 0, scriptpath=True, leaf_script=leaf.script, codeseparator_pos=0xffffffff, leaf_ver=leaf.version)
            sig = sign_schnorr(coin["sec"], sighash)
            control = bytes([leaf.version + tap.negflag]) + tap.internal_pubkey + leaf.merklebranch
            stack = [sig, leaf.script, control]
        if bad_sig:
            stack[0] = bytes([stack[0][0] ^ 1]) + stack[0][1:]
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = stack
        child.update(outpoint=COutPoint(tx.txid_int, 0), txout=tx.vout[0])
        return tx, child

    # Blocks

    def build_block(self, node, txs, *, version=VERSIONBITS_TOP_BITS):
        tip = node.getbestblockhash()
        header = node.getblockheader(tip)
        block = create_block(int(tip, 16), create_coinbase(header["height"] + 1), ntime=header["time"] + 1, version=version, txlist=txs)
        add_witness_commitment(block)
        block.solve()
        return block

    def submit_block(self, node, txs, *, version=VERSIONBITS_TOP_BITS, error=None):
        """Mine txs in a block with the given version on node's tip, checking the result."""
        block = self.build_block(node, txs, version=version)
        assert_equal(node.submitblock(block.serialize().hex()), error)
        if error is None:
            assert_equal(node.getbestblockhash(), block.hash_hex)
        return block.hash_hex

    def advance_to(self, node, height, *, sync_fun=None):
        """Mine blocks on node up to height, including whatever is in its mempool."""
        if height > node.getblockcount():
            self.generate(node, height - node.getblockcount(), sync_fun=sync_fun or self.sync01)
        assert_equal(node.getblockcount(), height)

    def trip_deployment(self, node, blockhash=None):
        return node.getdeploymentinfo(*([blockhash] if blockhash else []))["deployments"]["tripwire_trip"]

    def assert_trip_status(self, node, status, status_next, blockhash=None):
        """Check the trip deployment status at the tip (or blockhash), and for the block after it."""
        bip9 = self.trip_deployment(node, blockhash)["bip9"]
        assert_equal((bip9["status"], bip9["status_next"]), (status, status_next))

    def assert_tripped(self, node, tripped):
        """Check whether the next block is tripped."""
        assert_equal(self.trip_deployment(node)["active"], tripped)

    def run_test(self):
        node = self.nodes[0]
        self.wallet = MiniWallet(node)
        self.generate(self.wallet, 10, sync_fun=self.sync01)
        self.generate(node, COINBASE_MATURITY, sync_fun=self.sync01)

        self.test_deployment_info()
        self.test_leaf_rules()
        self.test_defined()
        self.test_signal_rules()
        self.test_trip()
        self.test_after_trip()
        self.test_reorgs()
        self.test_restart()
        self.test_assumevalid()
        self.test_lockdown()

    def test_deployment_info(self):
        self.log.info("getdeploymentinfo reports the trip deployment, defined, and not Miner Lockdown, which is disabled")
        node = self.nodes[0]
        info = node.getdeploymentinfo()
        assert "tripwire_lockdown" not in info["deployments"]
        assert_equal(info["deployments"]["tripwire_trip"], {
            "type": "bip9",
            "active": False,
            "bip9": {
                "start_time": 0,
                "timeout": 0x7fffffffffffffff,
                "min_activation_height": 0,
                "status": "defined",
                "since": 0,
                "status_next": "defined",
            },
        })
        assert "TRIPWIRE_TRIPPED" not in info["script_flags"]

    def test_leaf_rules(self):
        self.log.info("Before the trip, 0xc4 spends are valid and standard, and they have the Tapscript rules")
        node = self.nodes[0]
        coins = [self.tap_coin(node, self.wallet) for _ in range(3)]
        self.generate(node, 1, sync_fun=self.sync01)

        tx, _ = self.spend(coins[0], "c4")
        # So do the signing RPCs, which verify scripts with the standard flags but no chain at hand.
        assert_equal(node.signrawtransactionwithkey(tx.serialize().hex(), [])["complete"], True)
        node.sendrawtransaction(tx.serialize().hex())
        self.sync01()
        assert tx.txid_hex in self.nodes[1].getrawmempool()
        self.generate(node, 1, sync_fun=self.sync01)
        assert tx.txid_hex in node.getblock(node.getbestblockhash())["tx"]

        self.log.info("An invalid 0xc4 signature is rejected, in the mempool and in a block")
        bad_tx, _ = self.spend(coins[1], "c4", bad_sig=True)
        assert_raises_rpc_error(-26, f"mempool-script-verify-flag-failed ({ERR_SIG})", node.sendrawtransaction, bad_tx.serialize().hex())
        self.submit_block(node, [bad_tx], error=f"block-script-verify-flag-failed ({ERR_SIG})")

        self.log.info("0xc0 spends work as usual")
        tx, _ = self.spend(coins[2], "c0")
        node.sendrawtransaction(tx.serialize().hex())
        self.generate(node, 1, sync_fun=self.sync01)

    def test_defined(self):
        self.log.info("In the first period the trip deployment is DEFINED: neither rule applies, and nothing counts")
        node = self.nodes[0]
        triggers = [self.trigger_coin(node, self.wallet) for _ in range(2)]
        self.generate(node, 1, sync_fun=self.sync01)
        trigger_tx, _ = self.spend(triggers[0], "trigger")
        self.submit_block(node, [trigger_tx])
        self.submit_block(node, [], version=TRIP_SIGNAL)
        # Templates do not signal.
        trigger_tx, _ = self.spend(triggers[1], "trigger")
        node.sendrawtransaction(trigger_tx.serialize().hex())
        gbt = node.getblocktemplate({"rules": ["segwit"]})
        assert_equal(gbt["version"] & TRIP_SIGNAL, VERSIONBITS_TOP_BITS)
        assert "transactions" in gbt["mutable"]
        assert_equal(gbt["vbrequired"], 0)
        block_hash = self.generate(node, 1, sync_fun=self.sync01)[0]
        assert trigger_tx.txid_hex in node.getblock(block_hash)["tx"]
        self.assert_trip_status(node, "defined", "defined")
        self.advance_to(node, PERIOD - 1)
        self.assert_trip_status(node, "defined", "started")
        self.generate(node, 1, sync_fun=self.sync01)
        self.assert_trip_status(node, "started", "started")
        assert_equal(self.trip_deployment(node)["bip9"]["since"], PERIOD)

    def test_signal_rules(self):
        self.log.info("Once STARTED, a block with a trigger spend must signal the trip deployment, and vice versa")
        node = self.nodes[0]
        trigger = self.trigger_coin(node, self.wallet)
        self.generate(node, 1, sync_fun=self.sync01)
        trigger_tx, _ = self.spend(trigger, "trigger")

        self.submit_block(node, [trigger_tx], error="bad-tripwire-signal-missing")

        self.log.info("A signalling header locks the deployment in for the headers after it, but not for the chain tip until its block is valid")
        signalling = self.build_block(node, [], version=TRIP_SIGNAL)
        headers = [signalling]
        while node.getblockcount() + len(headers) < 2 * PERIOD:
            prev = headers[-1]
            block = create_block(prev.hash_int, create_coinbase(node.getblockcount() + len(headers) + 1), ntime=prev.nTime + 1, version=VERSIONBITS_TOP_BITS)
            block.solve()
            headers.append(block)
        for block in headers:
            node.submitheader(CBlockHeader(block).serialize().hex())
        self.assert_trip_status(node, "locked_in", "locked_in", blockhash=headers[-1].hash_hex)
        self.assert_trip_status(node, "started", "started")
        assert_equal(node.submitblock(signalling.serialize().hex()), "bad-tripwire-trigger-missing")
        self.assert_trip_status(node, "started", "started")

        self.log.info("Also if the block that spends the Tripwire output creates it")
        funding_tx = self.wallet.create_self_transfer()["tx"]
        funding_tx.vout[0].scriptPubKey = TRIGGER_SPK
        trigger_tx, _ = self.spend({"outpoint": COutPoint(funding_tx.txid_int, 0), "txout": funding_tx.vout[0]}, "trigger")
        txs = [funding_tx, trigger_tx]
        self.submit_block(node, txs, error="bad-tripwire-signal-missing")
        txs_hex = [tx.serialize().hex() for tx in txs]
        block = self.generateblock(node, self.wallet.get_address(), txs_hex, submit=False, sync_fun=self.no_op)
        assert_equal(from_hex(CBlock(), block["hex"]).nVersion & TRIP_SIGNAL, TRIP_SIGNAL)
        # Looking for a trigger spend copes with a block that is not valid.
        assert_raises_rpc_error(-25, "TestBlockValidity failed: bad-txns-inputs-missingorspent", self.generateblock, node, self.wallet.get_address(), txs_hex[:1] * 2)

    def test_trip(self):
        self.log.info("The trigger spend relays as standard, and templates that include it signal the trip deployment")
        node = self.nodes[0]
        trigger = self.trigger_coin(node, self.wallet)
        self.late_triggers = [self.trigger_coin(node, self.wallet) for _ in range(3)]
        self.c4_coins = [self.tap_coin(node, self.wallet) for _ in range(8)]
        self.other_coins = [self.tap_coin(node, self.wallet) for _ in range(4)]
        self.generate(node, 1, sync_fun=self.sync01)

        self.trigger_tx, self.trigger_output = self.spend(trigger, "trigger")
        node.sendrawtransaction(self.trigger_tx.serialize().hex())
        self.sync01()
        assert self.trigger_tx.txid_hex in self.nodes[1].getrawmempool()
        gbt = node.getblocktemplate({"rules": ["segwit"]})
        assert_equal(gbt["version"] & TRIP_SIGNAL, TRIP_SIGNAL)
        assert self.trigger_tx.txid_hex in [tx["txid"] for tx in gbt["transactions"]]
        # Whether a block signals the trip deployment is not for getblocktemplate clients to choose: the template
        # requires the bit, and does not let them change its transactions.
        assert "tripwire_trip" not in gbt["vbavailable"]
        assert all("tripwire_trip" not in rule for rule in gbt["rules"])
        assert_equal(gbt["vbrequired"], 1 << TRIP_BIT)
        assert_equal(gbt["mutable"], ["time", "prevblock"])

        self.log.info("The tripping block locks the deployment in at the end of the period, and 0xc4 spends stay valid until it is active")
        c4_tx, _ = self.spend(self.c4_coins[0], "c4")
        node.sendrawtransaction(c4_tx.serialize().hex())
        self.trip_hash = self.generateblock(node, self.wallet.get_address(), [self.trigger_tx.txid_hex, c4_tx.txid_hex], sync_fun=self.sync01)["hash"]
        self.trip_height = node.getblockcount()
        assert self.trip_height < 2 * PERIOD
        for n in self.nodes[0:2]:
            assert_equal(n.getblockheader(self.trip_hash)["version"] & TRIP_SIGNAL, TRIP_SIGNAL)
            self.assert_trip_status(n, "started", "started")
            stats = self.trip_deployment(n)["bip9"]["statistics"]
            assert_equal((stats["count"], stats["threshold"], stats["possible"]), (1, 1, True))
            self.assert_tripped(n, False)

        self.log.info("Until LOCKED_IN, the signal rules still apply")
        trigger_tx, _ = self.spend(self.late_triggers[0], "trigger")
        self.submit_block(node, [trigger_tx], error="bad-tripwire-signal-missing")
        self.submit_block(node, [], version=TRIP_SIGNAL, error="bad-tripwire-trigger-missing")
        self.advance_to(node, 2 * PERIOD - 1)
        self.assert_trip_status(node, "started", "locked_in")
        self.generate(node, 1, sync_fun=self.sync01)
        self.assert_trip_status(node, "locked_in", "locked_in")
        self.assert_tripped(node, False)

        self.log.info("From LOCKED_IN on, neither rule applies, and templates with a trigger spend do not signal")
        self.submit_block(node, [trigger_tx])
        self.submit_block(node, [], version=TRIP_SIGNAL)
        trigger_tx, _ = self.spend(self.late_triggers[1], "trigger")
        node.sendrawtransaction(trigger_tx.serialize().hex())
        gbt = node.getblocktemplate({"rules": ["segwit"]})
        assert trigger_tx.txid_hex in [tx["txid"] for tx in gbt["transactions"]]
        assert_equal(gbt["version"] & TRIP_SIGNAL, VERSIONBITS_TOP_BITS)
        block_hash = self.generate(node, 1, sync_fun=self.sync01)[0]
        assert trigger_tx.txid_hex in node.getblock(block_hash)["tx"]
        c4_tx, _ = self.spend(self.c4_coins[1], "c4")
        node.sendrawtransaction(c4_tx.serialize().hex())
        block_hash = self.generate(node, 1, sync_fun=self.sync01)[0]
        assert c4_tx.txid_hex in node.getblock(block_hash)["tx"]

        self.log.info("The last LOCKED_IN block may contain 0xc4 spends; 0xc4 spends left in the mempool are evicted")
        self.advance_to(node, 3 * PERIOD - 2)
        # One 0xc4 spend goes in that block, others stay in the mempool, one with a child.
        self.c4_in_block, self.c4_in_block_output = self.spend(self.c4_coins[2], "c4")
        self.c4_evicted, c4_output = self.spend(self.c4_coins[3], "c4")
        self.c4_child, _ = self.spend(c4_output, "key")
        c0_tx, _ = self.spend(self.other_coins[0], "c0")
        key_tx, _ = self.spend(self.other_coins[1], "key")
        for tx in [self.c4_in_block, self.c4_evicted, self.c4_child, c0_tx, key_tx]:
            node.sendrawtransaction(tx.serialize().hex())
        self.sync01()

        self.last_untripped = self.generateblock(node, self.wallet.get_address(), [self.c4_in_block.txid_hex], sync_fun=self.sync01)["hash"]
        for n in self.nodes[0:2]:
            self.assert_trip_status(n, "locked_in", "active")
            self.assert_tripped(n, True)
            assert "TRIPWIRE_TRIPPED" not in n.getdeploymentinfo()["script_flags"]
            mempool = n.getrawmempool()
            assert self.c4_evicted.txid_hex not in mempool
            assert self.c4_child.txid_hex not in mempool
            assert c0_tx.txid_hex in mempool
            assert key_tx.txid_hex in mempool
        self.generate(node, 1, sync_fun=self.sync01)
        assert_equal(node.getrawmempool(), [])
        self.assert_trip_status(node, "active", "active")
        assert_equal(self.trip_deployment(node)["height"], 3 * PERIOD)

    def test_after_trip(self):
        node = self.nodes[0]
        self.log.info("After the trip, 0xc4 spends are invalid, in the mempool and in blocks")
        tx, _ = self.spend(self.c4_coins[4], "c4")
        assert "TRIPWIRE_TRIPPED" in node.getdeploymentinfo()["script_flags"]
        assert_raises_rpc_error(-26, f"mempool-script-verify-flag-failed ({ERR_TRIPPED})", node.sendrawtransaction, tx.serialize().hex())
        self.submit_block(node, [tx], error=f"block-script-verify-flag-failed ({ERR_TRIPPED})")
        # Even with a bad signature, the error is that 0xc4 is disabled.
        bad_tx, _ = self.spend(self.c4_coins[4], "c4", bad_sig=True)
        self.submit_block(node, [bad_tx], error=f"block-script-verify-flag-failed ({ERR_TRIPPED})")

        self.log.info("0xc0 and key path spends still work")
        c0_tx, _ = self.spend(self.other_coins[2], "c0")
        key_tx, _ = self.spend(self.other_coins[3], "key")
        for tx in [c0_tx, key_tx]:
            node.sendrawtransaction(tx.serialize().hex())
        self.generate(node, 1, sync_fun=self.sync01)
        assert_equal(node.getrawmempool(), [])

        self.log.info("After the trip, signals and trigger spends are unconstrained")
        trigger_tx, _ = self.spend(self.late_triggers[2], "trigger")
        self.submit_block(node, [trigger_tx])
        self.submit_block(node, [], version=TRIP_SIGNAL)
        self.sync01()
        self.assert_tripped(node, True)

    def test_reorgs(self):
        self.log.info("A reorg back below the activation boundary re-allows 0xc4 spends")
        node = self.nodes[0]
        # Keep node1 on this branch for now.
        self.disconnect_nodes(0, 1)
        branch_a_tip = node.getbestblockhash()
        parent = node.getblockheader(self.last_untripped)["previousblockhash"]
        node.invalidateblock(parent)
        self.assert_trip_status(node, "locked_in", "locked_in")
        self.assert_tripped(node, False)
        assert self.c4_in_block.txid_hex in node.getrawmempool()
        node.sendrawtransaction(self.c4_evicted.serialize().hex())

        self.log.info("A reorg across that boundary evicts them, whatever the mempool has that depends on the disconnected block")
        # A competing block confirms the 0xc4 spend that the last untripped block does. The mempool has a spend of
        # its output, whose lock points are in the block that the reorg disconnects.
        self.generateblock(node, self.wallet.get_address(), [self.c4_in_block.txid_hex], sync_fun=self.no_op)
        self.assert_tripped(node, False)
        c4_in_block_child, _ = self.spend(self.c4_in_block_output, "key")
        node.sendrawtransaction(c4_in_block_child.serialize().hex())
        node.reconsiderblock(parent)
        assert_equal(node.getbestblockhash(), branch_a_tip)
        self.assert_tripped(node, True)
        mempool = node.getrawmempool()
        for tx in [self.c4_in_block, self.c4_evicted]:
            assert tx.txid_hex not in mempool
        assert c4_in_block_child.txid_hex in mempool

        self.log.info("A reorg removing the tripping block restores 0xc4 spends")
        # This disconnects too many blocks for invalidateblock to re-add their transactions to the mempool.
        node.invalidateblock(self.trip_hash)
        self.assert_trip_status(node, "started", "started")
        self.assert_tripped(node, False)
        node.sendrawtransaction(self.c4_evicted.serialize().hex())

        self.log.info("Reorging onto a tripped branch leaves no 0xc4 spend in the mempool")
        # Branch B confirms the 0xc4 spend evicted earlier, but is shorter than branch A.
        fork_hash = node.getbestblockhash()
        b1 = self.generateblock(node, self.wallet.get_address(), [self.c4_evicted.txid_hex], sync_fun=self.no_op)["hash"]
        assert_equal(node.getblockheader(b1)["previousblockhash"], fork_hash)
        # The mempool has its child, whose input the reorg unconfirms, and an unrelated 0xc4 spend.
        c4_pending, _ = self.spend(self.c4_coins[4], "c4")
        for tx in [self.c4_child, c4_pending]:
            node.sendrawtransaction(tx.serialize().hex())
        node.reconsiderblock(self.trip_hash)
        assert_equal(node.getbestblockhash(), branch_a_tip)
        self.assert_tripped(node, True)
        mempool = node.getrawmempool()
        for tx in [self.c4_evicted, self.c4_child, c4_pending, self.c4_in_block]:
            assert tx.txid_hex not in mempool

        self.log.info("The wire can trip again on another branch")
        node.invalidateblock(self.trip_hash)
        assert_equal(node.getbestblockhash(), b1)
        self.assert_tripped(node, False)
        c4_tx, _ = self.spend(self.c4_coins[5], "c4")
        node.sendrawtransaction(c4_tx.serialize().hex())
        self.trip_hash_b = self.generateblock(node, self.wallet.get_address(), [self.trigger_tx.serialize().hex(), c4_tx.txid_hex], sync_fun=self.no_op)["hash"]
        assert_equal(node.getblockheader(self.trip_hash_b)["version"] & TRIP_SIGNAL, TRIP_SIGNAL)
        assert_equal(node.getblockheader(self.trip_hash_b)["previousblockhash"], b1)
        self.advance_to(node, 3 * PERIOD - 1, sync_fun=self.no_op)
        self.assert_trip_status(node, "locked_in", "active")
        tx, _ = self.spend(self.c4_coins[6], "c4")
        self.submit_block(node, [tx], error=f"block-script-verify-flag-failed ({ERR_TRIPPED})")
        # Make branch B the longest, and have node1 reorg onto it. Both branches confirm the trigger spend. node1
        # has a spend of its output in the mempool, whose lock points are in the tripping block it disconnects.
        trigger_child, _ = self.spend(self.trigger_output, "key")
        self.nodes[1].sendrawtransaction(trigger_child.serialize().hex())
        branch_a_height = node.getblockheader(branch_a_tip)["height"]
        self.advance_to(node, branch_a_height + 1, sync_fun=self.no_op)
        self.connect_nodes(0, 1)
        # Mempools may differ, as invalidateblock above dropped some transactions node1 re-adds.
        self.sync_blocks(self.nodes[0:2])
        assert_equal(self.nodes[1].getblockheader(self.trip_hash)["confirmations"], -1)
        self.assert_tripped(self.nodes[1], True)
        assert trigger_child.txid_hex in self.nodes[1].getrawmempool()

    def test_restart(self):
        self.log.info("The tripped state survives a restart")
        node = self.nodes[0]
        self.restart_node(0)
        self.assert_trip_status(node, "started", "started", blockhash=self.trip_hash_b)
        self.assert_trip_status(node, "active", "active")
        # The invalidated branch keeps its state too.
        self.assert_trip_status(node, "locked_in", "active", blockhash=self.last_untripped)
        self.assert_tripped(node, True)
        tx, _ = self.spend(self.c4_coins[6], "c4")
        assert_equal(node.testmempoolaccept([tx.serialize().hex()])[0]["reject-reason"], f"mempool-script-verify-flag-failed ({ERR_TRIPPED})")

    def test_assumevalid(self):
        self.log.info("A node syncing the tripped chain under -assumevalid enforces the trip")
        node = self.nodes[0]
        assumevalid_hash = node.getbestblockhash()
        assumevalid_height = node.getblockcount()
        # Scripts are only skipped for blocks buried under two weeks of work.
        self.generate(node, 2100, sync_fun=self.no_op)

        node2 = self.nodes[2]
        self.restart_node(2, extra_args=[f"-assumevalid={assumevalid_hash}"])
        # Give node2 all headers first, so that it skips scripts from the first block on.
        hashes = node.batch([node.getblockhash.get_request(h) for h in range(1, node.getblockcount() + 1)])
        headers = node.batch([node.getblockheader.get_request(h["result"], False) for h in hashes])
        for r in node2.batch([node2.submitheader.get_request(h["result"]) for h in headers]):
            assert_equal(r.get("error"), None)
        with node2.assert_debug_log(expected_msgs=[
            "Disabling script verification at block #1 ",
            f"Enabling script verification at block #{assumevalid_height + 1} ",
        ]):
            self.connect_nodes(2, 0)
            self.sync_blocks([node, node2], timeout=300)
        self.assert_tripped(node2, True)
        self.assert_trip_status(node2, "started", "started", blockhash=self.trip_hash_b)
        tx, _ = self.spend(self.c4_coins[6], "c4")
        assert_equal(node2.testmempoolaccept([tx.serialize().hex()])[0]["reject-reason"], f"mempool-script-verify-flag-failed ({ERR_TRIPPED})")
        self.submit_block(node2, [tx], error=f"block-script-verify-flag-failed ({ERR_TRIPPED})")
        self.disconnect_nodes(2, 0)

    def lockdown_deployment(self, node):
        return node.getdeploymentinfo()["deployments"]["tripwire_lockdown"]

    def assert_lockdown_status(self, node, status, status_next):
        bip9 = self.lockdown_deployment(node)["bip9"]
        assert_equal((bip9["status"], bip9["status_next"]), (status, status_next))

    def assert_c4_allowed(self, node, tx, allowed):
        result = node.testmempoolaccept([tx.serialize().hex()])[0]
        assert_equal(result["allowed"], allowed)
        if not allowed:
            assert_equal(result["reject-reason"], f"mempool-script-verify-flag-failed ({ERR_TRIPPED})")

    def test_lockdown(self):
        self.log.info("Miner Lockdown is a BIP9 deployment that templates signal with its bit while STARTED")
        node = self.nodes[3]
        wallet = MiniWallet(node)
        self.generate(wallet, 10, sync_fun=self.no_op)
        self.generate(node, COINBASE_MATURITY, sync_fun=self.no_op)
        coins = [self.tap_coin(node, wallet) for _ in range(3)]
        trigger = self.trigger_coin(node, wallet)
        self.advance_to(node, PERIOD - 1, sync_fun=self.no_op)
        self.assert_lockdown_status(node, "defined", "started")
        gbt = node.getblocktemplate({"rules": ["segwit"]})
        assert_equal(gbt["vbavailable"]["tripwire_lockdown"], LOCKDOWN_BIT)
        assert gbt["version"] & (1 << LOCKDOWN_BIT)
        assert "tripwire_lockdown" not in gbt["rules"]
        start_hash = self.generate(node, 1, sync_fun=self.no_op)[0]
        assert_equal(self.lockdown_deployment(node)["bip9"]["bit"], LOCKDOWN_BIT)
        self.advance_to(node, 2 * PERIOD - 1, sync_fun=self.no_op)
        self.assert_lockdown_status(node, "started", "locked_in")
        assert_equal(self.lockdown_deployment(node)["bip9"]["statistics"]["count"], PERIOD)

        self.log.info("0xc4 spends stay valid until it is active, then they are evicted and invalid, without a trip")
        self.advance_to(node, 3 * PERIOD - 2, sync_fun=self.no_op)
        c4_in_block, _ = self.spend(coins[0], "c4")
        c4_evicted, _ = self.spend(coins[1], "c4")
        for tx in [c4_in_block, c4_evicted]:
            node.sendrawtransaction(tx.serialize().hex())
        last_unlocked = self.generateblock(node, wallet.get_address(), [c4_in_block.txid_hex], sync_fun=self.no_op)["hash"]
        self.assert_lockdown_status(node, "locked_in", "active")
        self.assert_trip_status(node, "started", "started")
        assert_equal(node.getrawmempool(), [])
        self.assert_c4_allowed(node, c4_evicted, False)
        gbt = node.getblocktemplate({"rules": ["segwit"]})
        assert "tripwire_lockdown" in gbt["rules"]
        assert "tripwire_lockdown" not in gbt["vbavailable"]
        self.submit_block(node, [c4_evicted], error=f"block-script-verify-flag-failed ({ERR_TRIPPED})")
        self.generate(node, 1, sync_fun=self.no_op)
        assert "TRIPWIRE_TRIPPED" in node.getdeploymentinfo()["script_flags"]
        assert_equal(self.lockdown_deployment(node)["height"], 3 * PERIOD)

        self.log.info("A reorg back below the activation boundary re-allows 0xc4 spends")
        node.invalidateblock(last_unlocked)
        self.assert_lockdown_status(node, "locked_in", "locked_in")
        self.assert_c4_allowed(node, c4_evicted, True)
        node.reconsiderblock(last_unlocked)
        self.assert_c4_allowed(node, c4_evicted, False)

        self.log.info("A tripping block signals both deployments, and both active together trip the wire as either alone")
        node.invalidateblock(start_hash)
        trigger_tx, _ = self.spend(trigger, "trigger")
        trip_hash = self.generateblock(node, wallet.get_address(), [trigger_tx.serialize().hex()], sync_fun=self.no_op)["hash"]
        version = node.getblockheader(trip_hash)["version"]
        assert_equal(version & TRIP_SIGNAL, TRIP_SIGNAL)
        assert version & (1 << LOCKDOWN_BIT)
        self.advance_to(node, 2 * PERIOD - 1, sync_fun=self.no_op)
        self.assert_lockdown_status(node, "started", "locked_in")
        self.assert_trip_status(node, "started", "locked_in")
        assert_equal(self.lockdown_deployment(node)["bip9"]["statistics"]["count"], PERIOD)
        self.advance_to(node, 3 * PERIOD - 2, sync_fun=self.no_op)
        c4_tx, _ = self.spend(coins[2], "c4")
        self.assert_c4_allowed(node, c4_tx, True)
        self.generate(node, 1, sync_fun=self.no_op)
        self.assert_lockdown_status(node, "locked_in", "active")
        self.assert_trip_status(node, "locked_in", "active")
        self.assert_c4_allowed(node, c4_tx, False)


if __name__ == '__main__':
    TripwireTest(__file__).main()
