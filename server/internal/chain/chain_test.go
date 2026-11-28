package chain_test

import (
	"context"
	"testing"

	"github.com/Ivorisnoob/koda-cloud/server/internal/apierr"
	"github.com/Ivorisnoob/koda-cloud/server/internal/chain"
	"github.com/Ivorisnoob/koda-cloud/server/internal/chain/chaintest"
	"github.com/Ivorisnoob/koda-cloud/server/internal/ids"
	"github.com/Ivorisnoob/koda-cloud/server/internal/wire/cloudv1"
)

type memDevice struct {
	account ids.ID
	active  bool
}

// memLedger is an in-memory Ledger for one account, standing in for the
// store's transaction.
type memLedger struct {
	account ids.ID
	devices map[ids.ID]memDevice
	dsks    map[string]bool
	dxks    map[string]bool
	links   map[uint64]chain.Hash
}

func newMemLedger(account ids.ID) *memLedger {
	return &memLedger{account: account, devices: map[ids.ID]memDevice{}, dsks: map[string]bool{},
		dxks: map[string]bool{}, links: map[uint64]chain.Hash{}}
}

func (m *memLedger) DXKInUse(_ context.Context, dxk []byte) (bool, error) {
	return m.dxks[string(dxk)], nil
}

func (m *memLedger) clone() *memLedger {
	c := newMemLedger(m.account)
	for k, v := range m.devices {
		c.devices[k] = v
	}
	for k, v := range m.dsks {
		c.dsks[k] = v
	}
	for k, v := range m.dxks {
		c.dxks[k] = v
	}
	for k, v := range m.links {
		c.links[k] = v
	}
	return c
}

func (m *memLedger) Device(_ context.Context, id ids.ID) (chain.DeviceState, bool, error) {
	d, ok := m.devices[id]
	if !ok {
		return chain.DeviceUnknown, false, nil
	}
	if d.active {
		return chain.DeviceActive, d.account == m.account, nil
	}
	return chain.DeviceRemoved, d.account == m.account, nil
}

func (m *memLedger) DSKInUse(_ context.Context, dsk []byte) (bool, error) {
	return m.dsks[string(dsk)], nil
}

func (m *memLedger) ActiveDevices(context.Context) (int, error) {
	n := 0
	for _, d := range m.devices {
		if d.active && d.account == m.account {
			n++
		}
	}
	return n, nil
}

func (m *memLedger) LinkHash(_ context.Context, seq uint64) (chain.Hash, bool, error) {
	h, ok := m.links[seq]
	return h, ok, nil
}

func (m *memLedger) apply(l *chain.Link) {
	m.links[l.Seq] = l.Hash
	if l.Device != nil {
		m.devices[l.Device.ID] = memDevice{account: m.account, active: true}
		m.dsks[string(l.Device.DSK)] = true
		m.dxks[string(l.Device.DXK)] = true
	}
	if l.Kind == chain.KindRemoveDevice {
		m.devices[l.TargetDevice] = memDevice{account: m.account, active: false}
	}
}

type harness struct {
	t    *testing.T
	acct *chaintest.Account
	head chain.Head
	led  *memLedger
}

func newHarness(t *testing.T, label string) (*harness, *chaintest.Device) {
	first := chaintest.NewDevice(label + "/first")
	acct, g := chaintest.NewAccount(label, first)
	got, err := chain.VerifyGenesis(acct.ID, g)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, acct: acct, led: newMemLedger(acct.ID)}
	h.led.apply(got)
	h.head = chain.Head{AccountID: acct.ID, Seq: 0, Hash: got.Hash, AIK: got.AIK}
	return h, first
}

func (h *harness) append(l *cloudv1.ChainLink, limit int) (*chain.Result, error) {
	res, err := chain.VerifyAppend(context.Background(), h.head, l, limit, h.led)
	if err == nil && !res.Duplicate {
		h.led.apply(res.Link)
		h.head = applyHead(h.head, res.Link)
	}
	return res, err
}

func (h *harness) mustAppend(l *cloudv1.ChainLink) {
	h.t.Helper()
	if _, err := h.append(l, 10); err != nil {
		h.t.Fatal(err)
	}
}

func wantCode(t *testing.T, err error, code apierr.Code) {
	t.Helper()
	if err == nil {
		t.Fatalf("accepted, want %s", code)
	}
	if got := apierr.CodeOf(err); got != code {
		t.Fatalf("got %s (%v), want %s", got, err, code)
	}
}

func TestIdempotentRetry(t *testing.T) {
	h, _ := newHarness(t, "retry")
	l := h.acct.Add(chaintest.NewDevice("retry/second"))
	h.mustAppend(l)
	res, err := h.append(l, 10)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Duplicate {
		t.Fatal("retry not recognised")
	}
	// A retry with a forged signature is not a retry.
	forged := &cloudv1.ChainLink{SignedPayload: l.SignedPayload, Signature: append([]byte(nil), l.Signature...)}
	forged.Signature[0] ^= 1
	_, err = h.append(forged, 10)
	wantCode(t, err, apierr.BadSignature)
}

func TestDeviceLimit(t *testing.T) {
	h, _ := newHarness(t, "limit")
	h.mustAppend(h.acct.Add(chaintest.NewDevice("limit/2")))
	saved := *h.acct
	_, err := h.append(h.acct.Add(chaintest.NewDevice("limit/3")), 2)
	wantCode(t, err, apierr.LimitReached)
	*h.acct = saved
	if _, err := h.append(h.acct.Add(chaintest.NewDevice("limit/3")), 3); err != nil {
		t.Fatal(err)
	}
}

func TestDSKReuseAcrossAccounts(t *testing.T) {
	h1, first := newHarness(t, "one")
	h2, _ := newHarness(t, "two")
	// Account two tries to list account one's device key as its own,
	// under a fresh device id. The proof of possession cannot be made
	// without the private key, so the attacker signs with its own key -
	// but even a correct binding would be refused for reuse.
	victim := *first
	victim.ID = chaintest.ID("device/reused")
	h2.led.dsks = h1.led.dsks // one server, one DSK set
	_, err := h2.append(h2.acct.Add(&victim), 10)
	wantCode(t, err, apierr.ChainConflict)
}

func TestRemovedDeviceCannotBeTargeted(t *testing.T) {
	h, _ := newHarness(t, "removed")
	d := chaintest.NewDevice("removed/2")
	h.mustAppend(h.acct.Add(d))
	h.mustAppend(h.acct.Add(chaintest.NewDevice("removed/3")))
	h.mustAppend(h.acct.Remove(d))
	saved := *h.acct
	_, err := h.append(h.acct.Remove(d), 10)
	wantCode(t, err, apierr.ChainConflict)
	*h.acct = saved
	_, err = h.append(h.acct.Rename(d, nil), 10)
	wantCode(t, err, apierr.ChainConflict)
}

func TestOtherAccountsDeviceCannotBeTargeted(t *testing.T) {
	h1, _ := newHarness(t, "a1")
	h2, first2 := newHarness(t, "a2")
	h1.mustAppend(h1.acct.Add(chaintest.NewDevice("a1/2")))
	// Make account two's device visible in account one's ledger as
	// belonging elsewhere.
	h1.led.devices[first2.ID] = memDevice{account: h2.acct.ID, active: true}
	_, err := h1.append(h1.acct.Remove(first2), 10)
	wantCode(t, err, apierr.ChainConflict)
}

func TestChainCap(t *testing.T) {
	h, first := newHarness(t, "cap")
	extra := chaintest.NewDevice("cap/2")
	h.mustAppend(h.acct.Add(extra))
	// Jump the head to the cap without building 10000 links.
	h.head.Seq = chain.MaxLinks - 1
	h.acct.Seq = chain.MaxLinks - 1
	h.acct.Head = h.head.Hash
	saved := *h.acct
	_, err := h.append(h.acct.Rename(first, nil), 10)
	wantCode(t, err, apierr.LimitReached)
	*h.acct = saved
	// Removal stays possible beyond the cap.
	if _, err := h.append(h.acct.Remove(extra), 10); err != nil {
		t.Fatalf("removal refused at the cap: %v", err)
	}
}

func TestEnvelopeBounds(t *testing.T) {
	h, _ := newHarness(t, "bounds")
	_, err := h.append(&cloudv1.ChainLink{SignedPayload: make([]byte, chain.MaxPayloadSize+1), Signature: make([]byte, 64)}, 10)
	wantCode(t, err, apierr.TooLarge)
	_, err = h.append(&cloudv1.ChainLink{SignedPayload: []byte{1}, Signature: make([]byte, 63)}, 10)
	wantCode(t, err, apierr.Malformed)
	_, err = h.append(nil, 10)
	wantCode(t, err, apierr.Malformed)
}

func FuzzVerifyAppend(f *testing.F) {
	first := chaintest.NewDevice("fuzz/first")
	acct, g := chaintest.NewAccount("fuzz", first)
	gl, err := chain.VerifyGenesis(acct.ID, g)
	if err != nil {
		f.Fatal(err)
	}
	head := chain.Head{AccountID: acct.ID, Hash: gl.Hash, AIK: gl.AIK}
	saved := *acct
	f.Add(acct.Add(chaintest.NewDevice("fuzz/second")).SignedPayload)
	*acct = saved
	f.Add(acct.Remove(first).SignedPayload)
	*acct = saved
	f.Add(acct.Rotate().SignedPayload)
	f.Add(g.SignedPayload)
	// Signature bytes are fuzzed in internal/sig. Here every payload is
	// signed with the real AIK, so the fuzzer reaches the strict decoder and
	// every chain rule behind the signature check.
	f.Fuzz(func(t *testing.T, payload []byte) {
		led := newMemLedger(acct.ID)
		led.apply(gl)
		l := chaintest.SignLink(acct.AIK, payload)
		res, err := chain.VerifyAppend(context.Background(), head, l, 10, led)
		if err == nil && !res.Duplicate && res.Link.Seq != 1 {
			t.Fatalf("accepted seq %d after head 0", res.Link.Seq)
		}
	})
}

func FuzzVerifyGenesis(f *testing.F) {
	first := chaintest.NewDevice("fuzzg/first")
	acct, g := chaintest.NewAccount("fuzzg", first)
	f.Add(g.SignedPayload, g.Signature)
	f.Fuzz(func(t *testing.T, payload, signature []byte) {
		l, err := chain.VerifyGenesis(acct.ID, &cloudv1.ChainLink{SignedPayload: payload, Signature: signature})
		if err == nil && (l.Seq != 0 || l.Device == nil) {
			t.Fatal("accepted a genesis without a device")
		}
	})
}
