// PILOT-STATUS FORK (retry keeps additional nodes): a retry must carry the same additional
// nodes (e.g. <biz> for native_flow buttons) as the original send.

package whatsmeow

import (
	"context"
	"reflect"
	"testing"

	"google.golang.org/protobuf/proto"

	waBinary "go.mau.fi/whatsmeow/binary"
	"go.mau.fi/whatsmeow/proto/waE2E"
	"go.mau.fi/whatsmeow/types"
)

func newRetryCacheClient() *Client {
	return &Client{recentMessagesMap: make(map[recentMessageKey]RecentMessage, recentMessagesSize)}
}

func nativeFlowBizNodes() []waBinary.Node {
	return []waBinary.Node{{
		Tag: "biz",
		Content: []waBinary.Node{{
			Tag:   "interactive",
			Attrs: waBinary.Attrs{"type": "native_flow", "v": "1"},
			Content: []waBinary.Node{{
				Tag:   "native_flow",
				Attrs: waBinary.Attrs{"v": "9", "name": "mixed"},
			}},
		}},
	}}
}

func nativeFlowMessage() *waE2E.Message {
	return &waE2E.Message{InteractiveMessage: &waE2E.InteractiveMessage{
		Body: &waE2E.InteractiveMessage_Body{Text: proto.String("pick one")},
		InteractiveMessage: &waE2E.InteractiveMessage_NativeFlowMessage_{
			NativeFlowMessage: &waE2E.InteractiveMessage_NativeFlowMessage{},
		},
	}}
}

func buildRetryContent(t *testing.T, cli *Client, to types.JID, id types.MessageID) []waBinary.Node {
	t.Helper()
	rm := cli.getRecentMessage(to, id)
	if rm.IsEmpty() {
		t.Fatal("message not in the recent message cache")
	}
	recipient := to
	recipient.Device = 0
	retry := rm.forDeviceRetry(recipient, types.NewADJID("100", 0, 9), types.NewJID("101", types.HiddenUserServer), false)
	enc := waBinary.Node{Tag: "enc", Attrs: waBinary.Attrs{"v": "2", "type": "msg"}}
	return cli.getMessageContent(enc, retry.wa, waBinary.Attrs{"type": "text"}, false, retry.retryExtraParams())
}

func TestRetryKeepsAdditionalNodes(t *testing.T) {
	cli := newRetryCacheClient()
	to := types.NewJID("200", types.HiddenUserServer)
	nodes := nativeFlowBizNodes()
	if err := cli.addRecentMessageWithNodes(context.Background(), to, "MSG1", nativeFlowMessage(), nil, &nodes); err != nil {
		t.Fatal(err)
	}
	content := buildRetryContent(t, cli, to, "MSG1")
	if len(content) != 2 || content[0].Tag != "enc" {
		t.Fatalf("unexpected retry content: %v", content)
	}
	if !reflect.DeepEqual(content[1], nativeFlowBizNodes()[0]) {
		t.Fatalf("retry lost the <biz> node: got %v", content[1])
	}
}

func TestRetryWithoutAdditionalNodesIsUnchanged(t *testing.T) {
	cli := newRetryCacheClient()
	to := types.NewJID("200", types.HiddenUserServer)
	if err := cli.addRecentMessage(context.Background(), to, "MSG2", nativeFlowMessage(), nil); err != nil {
		t.Fatal(err)
	}
	empty := []waBinary.Node{}
	if err := cli.addRecentMessageWithNodes(context.Background(), to, "MSG3", nativeFlowMessage(), nil, &empty); err != nil {
		t.Fatal(err)
	}
	for _, id := range []types.MessageID{"MSG2", "MSG3"} {
		rm := cli.getRecentMessage(to, id)
		if !reflect.DeepEqual(rm.retryExtraParams(), nodeExtraParams{}) {
			t.Fatalf("%s: extra params changed without nodes", id)
		}
		content := buildRetryContent(t, cli, to, id)
		enc := waBinary.Node{Tag: "enc", Attrs: waBinary.Attrs{"v": "2", "type": "msg"}}
		before := cli.getMessageContent(enc, rm.wa, waBinary.Attrs{"type": "text"}, false, nodeExtraParams{})
		if !reflect.DeepEqual(content, before) || len(content) != 1 {
			t.Fatalf("%s: retry content changed: %v", id, content)
		}
	}
	// The DB retry store keeps only the protobuf: such a retry has no nodes, as before.
	buf, err := proto.Marshal(nativeFlowMessage())
	if err != nil {
		t.Fatal(err)
	}
	fromStore, err := parseRecentMessage("wa", buf)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(fromStore.retryExtraParams(), nodeExtraParams{}) {
		t.Fatal("retry store message gained extra params")
	}
}

func TestRetryNodesAreCopiedFromCaller(t *testing.T) {
	cli := newRetryCacheClient()
	to := types.NewJID("200", types.HiddenUserServer)
	nodes := nativeFlowBizNodes()
	if err := cli.addRecentMessageWithNodes(context.Background(), to, "MSG4", nativeFlowMessage(), nil, &nodes); err != nil {
		t.Fatal(err)
	}
	// The caller reuses and mutates its slice after the send.
	inner := nodes[0].Content.([]waBinary.Node)
	inner[0].Attrs["type"] = "mutated"
	inner[0].Content.([]waBinary.Node)[0].Attrs["name"] = "mutated"
	nodes[0].Tag = "mutated"
	nodes = append(nodes, waBinary.Node{Tag: "extra"})
	_ = nodes

	content := buildRetryContent(t, cli, to, "MSG4")
	if len(content) != 2 || !reflect.DeepEqual(content[1], nativeFlowBizNodes()[0]) {
		t.Fatalf("cached nodes followed the caller's mutation: %v", content)
	}
	// Mutating a built retry stanza must not reach the cache either.
	content[1].Content.([]waBinary.Node)[0].Attrs["type"] = "mutated"
	again := buildRetryContent(t, cli, to, "MSG4")
	if !reflect.DeepEqual(again[1], nativeFlowBizNodes()[0]) {
		t.Fatal("retry stanza aliases the cache")
	}
}

func TestCloneNodesCopiesBytes(t *testing.T) {
	src := []waBinary.Node{{Tag: "a", Content: []byte{1, 2}}, {Tag: "b", Content: "text"}}
	dst := cloneNodes(src)
	src[0].Content.([]byte)[0] = 9
	if dst[0].Content.([]byte)[0] != 1 || dst[1].Content != "text" || dst[1].Attrs != nil {
		t.Fatalf("clone shares state: %v", dst)
	}
	if cloneNodes(nil) != nil {
		t.Fatal("nil clone not nil")
	}
}
