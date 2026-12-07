package whatsmeow

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"google.golang.org/protobuf/proto"

	waBinary "go.mau.fi/whatsmeow/binary"
	"go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
)

func prepareWithDetails(env *skdTestEnv) (*groupSendDetails, string) {
	env.t.Helper()
	skd, details := &skdSendState{}, &groupSendDetails{}
	var timings MessageDebugTimings
	phash, _, err := env.cli.prepareGroupMessageNode(
		env.ctx, env.cli.getOwnLID(), env.group, env.users, env.cli.GenerateMessageID(),
		&waE2E.Message{Conversation: proto.String("hello")}, &timings, nodeExtraParams{skd: skd, groupDetails: details},
	)
	if err != nil {
		env.t.Fatal(err)
	}
	env.cli.commitSKDRecipients(env.ctx, skd)
	return details, phash
}

func TestGroupSendDetails(t *testing.T) {
	env := newSKDTestEnv(t)
	env.addUser(2)
	env.addUser(1)
	first, phash := prepareWithDetails(env)
	if first.devices != 3 || first.keyed != 3 || first.phash != phash {
		t.Fatalf("first send: %+v (phash %s)", first, phash)
	}
	env.addUser(1)
	second, _ := prepareWithDetails(env)
	if second.devices != 4 || second.keyed != 1 || second.keyID != first.keyID || second.iteration != first.iteration+1 {
		t.Fatalf("second send: %+v after %+v", second, first)
	}
	third, _ := prepareWithDetails(env)
	if third.keyed != 0 || third.devices != 4 {
		t.Fatalf("third send: %+v", third)
	}

	first.serverPHash = "2:server"
	devices, keyed, keyID, iteration, gotPHash, server, ok := SendResponse{groupDetails: first}.GroupSendDetails()
	if !ok || devices != 3 || keyed != 3 || keyID != first.keyID || iteration != first.iteration || gotPHash != phash || server != "2:server" {
		t.Fatal("GroupSendDetails doesn't return the recorded values")
	}
	if _, _, _, _, _, _, ok = (SendResponse{}).GroupSendDetails(); ok {
		t.Fatal("a send without group details must report ok=false")
	}
}

func retryReceiptFor(env *skdTestEnv, dev types.JID, id string) (*events.Receipt, *waBinary.Node) {
	receipt := &events.Receipt{
		MessageSource: types.MessageSource{Chat: env.group, Sender: dev, IsGroup: true},
		MessageIDs:    []types.MessageID{id},
		Type:          types.ReceiptTypeRetry,
	}
	node := &waBinary.Node{
		Tag:     "receipt",
		Attrs:   waBinary.Attrs{"id": id, "from": env.group, "participant": dev},
		Content: []waBinary.Node{{Tag: "retry", Attrs: waBinary.Attrs{"id": id, "t": "1793000000", "count": "2"}}},
	}
	return receipt, node
}

func TestRetryReceiptObserverOutcomes(t *testing.T) {
	env := newSKDTestEnv(t)
	dev := env.devicesOf(env.addUser(1))[0]
	// Synchronous acks keep the ack of the receipt out of a background goroutine.
	env.cli.SynchronousAck = true
	var got []string
	env.cli.SetRetryReceiptObserver(func(chat, sender types.JID, id types.MessageID, count int, outcome string) {
		if chat != env.group || sender != dev {
			t.Errorf("wrong receipt: %s %s", chat, sender)
		}
		got = append(got, fmt.Sprintf("%s/%d/%s", id, count, outcome))
	})
	if err := env.cli.addRecentMessage(env.ctx, env.group, "KNOWN", &waE2E.Message{Conversation: proto.String("x")}, nil); err != nil {
		t.Fatal(err)
	}
	handle := func(id string) {
		receipt, node := retryReceiptFor(env, dev, id)
		env.cli.tryHandleRetryReceipt(env.ctx, receipt, node)
	}
	handle("UNKNOWN")
	handle("KNOWN")
	env.cli.PreRetryCallback = func(*events.Receipt, types.MessageID, int, *waE2E.Message) bool { return false }
	handle("KNOWN")
	env.cli.incomingRetryRequestCounter[incomingRetryKey{dev, "KNOWN"}] = 10
	handle("KNOWN")
	want := []string{"UNKNOWN/2/message_not_found", "KNOWN/2/not_connected", "KNOWN/2/rejected_by_callback", "KNOWN/2/too_many_retries"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v want %v", got, want)
	}

	// A broken or missing observer, and a receipt without ids, are harmless.
	env.cli.SetRetryReceiptObserver(func(types.JID, types.JID, types.MessageID, int, string) { panic("boom") })
	handle("UNKNOWN")
	env.cli.observeRetryReceipt(&events.Receipt{}, &waBinary.Node{}, "sent")
	env.cli.SetRetryReceiptObserver(nil)
	handle("UNKNOWN")
}

func TestRetryOutcomeFromError(t *testing.T) {
	for want, err := range map[string]error{
		"message_not_found":                   fmt.Errorf("%w %s", errRetryMessageNotFound, "ID"),
		"not_connected":                       fmt.Errorf("failed to send retry message: %w", ErrNotConnected),
		"cancelled":                           fmt.Errorf("x: %w", context.Canceled),
		"failed_to_encrypt_message_for_retry": errors.New("failed to encrypt message for retry: 5511999999999"),
		"error":                               errors.New("didn't get prekey bundle for 5511999999999@s.whatsapp.net: x"),
	} {
		if got := retryOutcomeFromError(err); got != want {
			t.Errorf("%v: got %q want %q", err, got, want)
		}
	}
}
