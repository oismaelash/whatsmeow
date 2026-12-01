package whatsmeow

import (
	"bytes"
	"testing"

	"go.mau.fi/whatsmeow/types"
)

// PILOT-STATUS FORK: with no hook, selectDevicePlaintext must pick exactly what the
// pre-patch inline rule picked: own user (PN or LID) with a DSM -> DSM, else base.
func TestSelectDevicePlaintextMatchesLegacyRuleWithoutHook(t *testing.T) {
	ownPN := types.NewADJID("100", 0, 9)
	ownLID := types.NewADJID("101", 0, 9)
	ownLID.Server = types.HiddenUserServer
	legacy := func(jid types.JID, base, dsm []byte) []byte {
		if (jid.User == ownPN.User || jid.User == ownLID.User) && dsm != nil {
			return dsm
		}
		return base
	}
	jids := []types.JID{
		types.NewADJID("100", 0, 0), types.NewADJID("100", 0, 3),
		{User: "101", Server: types.HiddenUserServer, Device: 2},
		types.NewADJID("200", 0, 0), types.NewADJID("200", 0, 5),
		{User: "201", Server: types.HiddenUserServer},
	}
	base, dsm := []byte("base"), []byte("dsm")
	for _, jid := range jids {
		for _, d := range [][]byte{dsm, nil} {
			if !bytes.Equal(selectDevicePlaintext(jid, ownPN, ownLID, base, d), legacy(jid, base, d)) {
				t.Fatalf("selection differs from legacy for %s (dsm=%v)", jid, d != nil)
			}
			if !bytes.Equal(selectDevicePlaintext(jid, ownPN, ownLID, base, d, nil), legacy(jid, base, d)) {
				t.Fatalf("nil variants differ from legacy for %s", jid)
			}
		}
	}
}
