package whatsmeow

import (
	"testing"

	waBinary "go.mau.fi/whatsmeow/binary"
)

func TestHasBusinessMetaNode(t *testing.T) {
	box := func(nodes ...waBinary.Node) nodeExtraParams {
		return nodeExtraParams{additionalNodes: &nodes}
	}
	if hasBusinessMetaNode(nodeExtraParams{}) {
		t.Fatal("nil additionalNodes must be false")
	}
	if hasBusinessMetaNode(box()) {
		t.Fatal("empty additionalNodes must be false")
	}
	if hasBusinessMetaNode(box(waBinary.Node{Tag: "meta"}, waBinary.Node{Tag: "bot"})) {
		t.Fatal("unrelated nodes must be false")
	}
	if !hasBusinessMetaNode(box(waBinary.Node{Tag: "biz"})) {
		t.Fatal("biz node must be true")
	}
	if !hasBusinessMetaNode(box(waBinary.Node{Tag: "meta"}, waBinary.Node{Tag: "hsm"})) {
		t.Fatal("hsm node must be true")
	}
}
