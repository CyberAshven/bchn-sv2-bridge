#!/usr/bin/env python3
"""test_large_templates.py: extension 0x4C54 (BCH large templates) on the
Template Distribution side. Unit checks of paging, the Kept bitmap and the
delta rule at each boundary, then a client over real TCP that negotiates the
extension and rebuilds every pushed list the way a 0x4C54 client does
(full, delta, and a push given up), checking each one against the
NewTemplate merkle path.
"""
import asyncio, struct, sys
import bch_tp_core as core
import sv2_framing as sv2
from bchn_sv2_bridge import Bridge, Client, push_frames, ctor_ids

# ------------------------------------------------------------- fixtures --
def fake_tx(i: int, pad: int = 0) -> bytes:
    """A distinct, well-formed transaction; pad grows its scriptSig."""
    script = struct.pack("<I", i) + b"\x51" * pad
    return (struct.pack("<i", 1) + core.varint(1) + bytes(32) + b"\xff" * 4
            + core.varint(len(script)) + script + b"\xff" * 4
            + core.varint(1) + struct.pack("<q", 1000)
            + core.varint(1) + b"\x51" + bytes(4))

def gbt_for(txs, height=959300, prev="33" * 32):
    """A getblocktemplate in CTOR order, as BCHN returns it."""
    entries = [{"txid": core.b2h_be(core.dsha(t)), "data": t.hex()} for t in txs]
    entries.sort(key=lambda e: e["txid"])
    return {"version": 0x20000000, "height": height, "previousblockhash": prev,
            "curtime": 1752170000, "bits": "207fffff", "coinbasevalue": 312500000,
            "transactions": entries}

def template_for(txs, tid):
    t = core.gbt_to_new_template(gbt_for(txs))
    t["template_id"] = tid
    return t

def unframe(f):
    ext = struct.unpack("<H", f[0:2])[0]
    ln = struct.unpack("<I", f[3:6] + b"\x00")[0]
    assert len(f) == 6 + ln
    return ext, f[2], f[6:]

def gives_merkle_path(txs, merkle_path):
    ids = [b"\x00" * 32] + [core.dsha(t) for t in txs]
    return core.merkle_path_for_coinbase(ids) == list(merkle_path) if txs \
        else list(merkle_path) == []

def ctor_sorted(txs):
    return sorted(txs, key=lambda t: core.dsha(t)[::-1])

# ---------------------------------------------------------------- units --
def test_pages_count_boundary():
    one = [b"x"]
    assert [len(p) for p in sv2.tx_pages(one * 65535)] == [65535]
    assert [len(p) for p in sv2.tx_pages(one * 65536)] == [65535, 1]
    assert [len(p) for p in sv2.tx_pages([])] == [0]
    print("  ok: pages at 65,535 and 65,536 transactions, empty list")

def test_pages_byte_boundary():
    room = sv2.MAX_FRAME_PAYLOAD - sv2.TX_PAGE_OVERHEAD
    a = b"a" * 1000000
    # fill a page to exactly the frame limit, then one byte over
    n_full = room // (3 + len(a))
    rest = room - n_full * (3 + len(a)) - 3
    exact = [a] * n_full + [b"b" * rest]
    assert [len(p) for p in sv2.tx_pages(exact)] == [n_full + 1]
    over = [a] * n_full + [b"b" * (rest + 1)]
    assert [len(p) for p in sv2.tx_pages(over)] == [n_full, 1]
    # every page, as the core Success, fits one frame
    for page in sv2.tx_pages(over):
        assert len(sv2.build_request_tx_data_success(1, b"", page)) - 6 \
            <= sv2.MAX_FRAME_PAYLOAD
    assert sv2.fits_one_success(exact) and not sv2.fits_one_success(over)
    print("  ok: page cut at the U24 frame limit, exact and one byte over")

def test_kept_bitmap_sizes():
    ids = [bytes([i]) * 32 for i in range(17)]
    for n, size in ((0, 0), (1, 1), (8, 1), (9, 2), (16, 2), (17, 3)):
        assert len(sv2.kept_bitmap(ids[:n], ids)) == size, n
    bm = sv2.kept_bitmap(ids[:9], [ids[0], ids[8]])
    assert bm == bytes([0b00000001, 0b00000001]), bm
    print("  ok: Kept is ceil(n/8) bytes, least significant bit first, "
          "high bits zero")

def test_delta_and_fallback():
    a = [fake_tx(i) for i in range(6)]
    t1 = template_for(a, 100)
    frames, form = push_frames(t1, None)
    assert form == "full"
    t2 = template_for(a[1:5] + [fake_tx(50), fake_tx(51)], 101)
    frames, form = push_frames(t2, (100, ctor_ids(t1)))
    assert form == "delta"
    ext, mt, p = unframe(frames[0])
    assert (ext, mt) == (sv2.EXT_LARGE_TEMPLATES, sv2.MSG_LT_KEPT)
    kept = sv2.parse_lt_kept(p)
    assert kept["template_id"] == 101 and kept["base_template_id"] == 100
    # rebuild as the client does: kept base transactions plus the added ones,
    # sorted by CTOR key, must give the template's merkle path
    base = ctor_sorted(a)
    keep = [tx for i, tx in enumerate(base)
            if (kept["kept"][i // 8] >> (i % 8)) & 1]
    added = []
    for f in frames[1:]:
        ext, mt, p = unframe(f)
        if ext == sv2.EXT_LARGE_TEMPLATES:
            added += sv2.parse_lt_transactions(p)["transaction_list"]
        else:
            assert mt == sv2.MSG_REQUEST_TX_DATA_SUCCESS
            added += sv2.parse_request_tx_data_success(p)["transaction_list"]
    assert len(added) == 2
    assert gives_merkle_path(ctor_sorted(keep + added), t2["merkle_path"])
    # a template that is not in CTOR order cannot be rebuilt by sorting, so
    # it goes out in full
    t3 = template_for(a, 102)
    t3["_tx_hex"].reverse(); t3["_txids_le"].reverse()
    assert push_frames(t3, (100, ctor_ids(t1)))[1] == "full"
    print("  ok: delta rebuilds to the merkle path; non-CTOR list falls "
          "back to full")

# ------------------------------------------------------------- over TCP --
class StepNode:
    def __init__(self, txs):
        self.txs = txs; self.height = 959300; self.prev = "33" * 32
    async def get_template(self):
        return gbt_for(self.txs, self.height, self.prev)
    async def best_hash(self): return self.prev
    async def submit_block(self, hexblock): return None

async def read_frame_ext(reader):
    hdr = await reader.readexactly(6)
    ext = struct.unpack("<H", hdr[0:2])[0]
    ln = struct.unpack("<I", hdr[3:6] + b"\x00")[0]
    return ext, hdr[2], (await reader.readexactly(ln) if ln else b"")

class LtClient:
    """Receives pushes the way the 0x4C54 Template Distribution client
    specification says, and checks every list against its merkle path."""
    def __init__(self, reader):
        self.reader = reader; self.base = None; self.lists = {}
    async def next_template(self):
        ext, mt, p = await read_frame_ext(self.reader)
        assert (ext, mt) == (0, sv2.MSG_NEW_TEMPLATE), (hex(ext), hex(mt))
        return sv2.parse_new_template(p)
    async def receive(self, t, expect_prevhash):
        tid = t["template_id"]
        form, received, kept_ids = "full", [], None
        while True:
            ext, mt, p = await read_frame_ext(self.reader)
            if (ext, mt) == (0, sv2.MSG_SET_NEW_PREV_HASH):
                assert expect_prevhash
                assert sv2.parse_set_new_prev_hash(p)["template_id"] == tid
                continue
            if (ext, mt) == (sv2.EXT_LARGE_TEMPLATES, sv2.MSG_LT_KEPT):
                k = sv2.parse_lt_kept(p)
                assert not received, "Kept after pages"
                assert self.base and k["base_template_id"] == self.base[0]
                base_list = self.base[1]
                assert len(k["kept"]) == (len(base_list) + 7) // 8
                kept_ids = [tx for i, tx in enumerate(base_list)
                            if (k["kept"][i // 8] >> (i % 8)) & 1]
                form = "delta"; continue
            if (ext, mt) == (sv2.EXT_LARGE_TEMPLATES, sv2.MSG_LT_TRANSACTIONS):
                page = sv2.parse_lt_transactions(p)
                assert page["template_id"] == tid
                received += page["transaction_list"]; continue
            if (ext, mt) == (0, sv2.MSG_REQUEST_TX_DATA_SUCCESS):
                s = sv2.parse_request_tx_data_success(p)
                assert s["template_id"] == tid and s["excess_data"] == b""
                received += s["transaction_list"]
                break
            if (ext, mt) == (0, sv2.MSG_NEW_TEMPLATE):
                # the provider gave this push up; drop the partial list and
                # the base, and expect the next one in full
                self.base = None
                return "given-up", sv2.parse_new_template(p)
            raise AssertionError(f"unexpected 0x{ext:04x}/0x{mt:02x}")
        full = received if kept_ids is None else ctor_sorted(kept_ids + received)
        assert gives_merkle_path(full, t["merkle_path"]), "list does not give merkle path"
        self.base = (tid, full)
        self.lists[tid] = full
        return form, None

async def tcp_flow():
    txs = [fake_tx(i) for i in range(40)]
    node = StepNode(txs)
    bridge = Bridge(node, log=lambda *a: None)
    server = await asyncio.start_server(bridge.handle_client, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(sv2.build_setup_connection(host="127.0.0.1", port=port))
    await writer.drain()
    ext, mt, p = await read_frame_ext(reader)
    assert mt == sv2.MSG_SETUP_CONNECTION_SUCCESS
    writer.write(sv2.build_request_extensions(1, [0x4C54, 0x0002]))
    await writer.drain()
    ext, mt, p = await asyncio.wait_for(read_frame_ext(reader), 2)
    assert (ext, mt) == (sv2.EXT_NEGOTIATION, sv2.MSG_REQUEST_EXTENSIONS_SUCCESS)
    assert sv2.parse_request_extensions_success(p) == {
        "request_id": 1, "supported_extensions": [0x4C54]}
    steps = ["granted"]
    c = LtClient(reader)
    writer.write(sv2.build_coinbase_output_constraints(2048, 400))
    await writer.drain()
    t = await c.next_template()
    form, _ = await c.receive(t, expect_prevhash=True)
    assert form == "full"; steps.append("full")
    # same tip, mempool moved: some transactions leave, some arrive
    node.txs = txs[5:] + [fake_tx(100 + i) for i in range(7)]
    await bridge.push_template("mempool-refresh")
    t = await c.next_template()
    form, _ = await c.receive(t, expect_prevhash=False)
    assert form == "delta"; steps.append("delta")
    # new tip, nothing kept
    node.prev = "44" * 32; node.height += 1
    node.txs = [fake_tx(200 + i) for i in range(3)]
    await bridge.push_template("new-block")
    t = await c.next_template()
    form, _ = await c.receive(t, expect_prevhash=True)
    assert form == "delta"; steps.append("delta-new-tip")
    # RequestTransactionData on a 0x4C54 connection: full list, base unchanged
    base_before = c.base
    writer.write(sv2.build_request_tx_data(t["template_id"])); await writer.drain()
    form, _ = await c.receive(t, expect_prevhash=False)
    assert form == "full" and c.lists[t["template_id"]] == base_before[1]
    c.base = base_before; steps.append("request-answered")
    # unknown template id
    writer.write(sv2.build_request_tx_data(12345)); await writer.drain()
    ext, mt, p = await read_frame_ext(reader)
    assert (ext, mt) == (0, sv2.MSG_REQUEST_TX_DATA_ERROR); steps.append("unknown-id")
    # a template past one Success: pushed in pages, and a request for it is
    # answered in pages too, where a standard client gets template-too-large
    node.txs = [fake_tx(300 + i, pad=60000) for i in range(600)]
    await bridge.push_template("mempool-refresh")
    t = await c.next_template()
    form, _ = await c.receive(t, expect_prevhash=False)
    assert not sv2.fits_one_success(c.lists[t["template_id"]])
    steps.append("paged-push")
    writer.write(sv2.build_request_tx_data(t["template_id"])); await writer.drain()
    ext, mt, p = await read_frame_ext(reader)
    assert (ext, mt) == (sv2.EXT_LARGE_TEMPLATES, sv2.MSG_LT_TRANSACTIONS), \
        "large template not answered in pages"
    while (ext, mt) != (0, sv2.MSG_REQUEST_TX_DATA_SUCCESS):
        ext, mt, p = await read_frame_ext(reader)
    steps.append("paged-request")
    # a standard client asking for the same template gets template-too-large
    r2, w2 = await asyncio.open_connection("127.0.0.1", port)
    w2.write(sv2.build_setup_connection(host="127.0.0.1", port=port))
    await w2.drain()
    await read_frame_ext(r2)
    w2.write(sv2.build_request_tx_data(t["template_id"])); await w2.drain()
    ext, mt, p = await asyncio.wait_for(read_frame_ext(r2), 5)
    assert (ext, mt) == (0, sv2.MSG_REQUEST_TX_DATA_ERROR), (hex(ext), hex(mt))
    rd = sv2.Reader(p)
    assert rd.u64() == t["template_id"] and rd.str0_255() == "template-too-large"
    w2.close()
    steps.append("standard-client-too-large")
    lt_state = next(iter(bridge.lt_clients.values()))
    writer.close()
    await asyncio.sleep(0.1)
    assert not bridge.lt_clients, "client state kept after disconnect"
    assert lt_state.task.done(), "sender task left running after disconnect"
    server.close(); await server.wait_closed()
    return steps

class SlowWriter:
    """Writer whose drain lets the test offer a newer template while a push
    is half sent, the case where the provider gives the push up."""
    def __init__(self): self.frames = []; self.on_drain = None
    def write(self, b): self.frames.append(bytes(b))
    async def drain(self):
        if self.on_drain: self.on_drain()

async def give_up_flow():
    bridge = Bridge(node=None, log=lambda *a: None)
    big = [fake_tx(i, pad=60000) for i in range(600)]    # several pages
    t1 = template_for(big, 1); t2 = template_for(big[:10], 2)
    for t in (t1, t2):
        bridge.templates[t["template_id"]] = (0, t, {})
    w = SlowWriter(); c = Client(w); c.large_templates = True
    c.base = (0, [])
    c.task = asyncio.create_task(bridge.lt_sender(c))
    nt1 = sv2.build_new_template(t1); nt2 = sv2.build_new_template(t2)
    pages_seen = []
    def on_drain():
        if (len(w.frames) >= 3 and c.pending is None
                and not pages_seen):
            pages_seen.append(len(w.frames))
            c.offer((t2, nt2, None))
    w.on_drain = on_drain
    c.offer((t1, nt1, None))
    await asyncio.sleep(0.2)
    c.task.cancel()
    kinds = [unframe(f)[:2] for f in w.frames]
    i2 = w.frames.index(nt2)
    assert (0, sv2.MSG_REQUEST_TX_DATA_SUCCESS) not in kinds[:i2], \
        "first push was completed instead of given up"
    after = kinds[i2 + 1:]
    assert after[0] != (sv2.EXT_LARGE_TEMPLATES, sv2.MSG_LT_KEPT), \
        "push after a give-up must be full"
    assert after[-1] == (0, sv2.MSG_REQUEST_TX_DATA_SUCCESS)
    assert c.base[0] == 2
    return "given-up-then-full"

def main():
    print("0x4C54 unit checks:")
    test_pages_count_boundary()
    test_pages_byte_boundary()
    test_kept_bitmap_sizes()
    test_delta_and_fallback()
    steps = asyncio.run(tcp_flow())
    print("  ok: over TCP:", " -> ".join(steps))
    print("  ok:", asyncio.run(give_up_flow()))
    print("LARGE TEMPLATES TESTS PASSED")

if __name__ == "__main__":
    sys.exit(main())
