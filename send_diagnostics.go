// Copyright (c) 2026 Pilot Status
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at http://mozilla.org/MPL/2.0/.

package whatsmeow

import (
	"context"
	"errors"
	"regexp"
	"strings"

	waBinary "go.mau.fi/whatsmeow/binary"
	"go.mau.fi/whatsmeow/types"
	"go.mau.fi/whatsmeow/types/events"
)

// PILOT-STATUS FORK (send diagnostics): what a group send and a retry receipt did, for the
// caller to log. Nothing here changes what is sent.

// groupSendDetails is filled while a group message is prepared and sent.
type groupSendDetails struct {
	devices, keyed     int
	keyID, iteration   uint32
	phash, serverPHash string
}

// GroupSendDetails describes a group send: how many devices the group has (without this one),
// how many of them got the sender key in this message, the sender key ID and iteration the
// message was encrypted with, and the participant hash we sent and the server returned (empty
// if it returned none). ok is false if the message wasn't sent to a group.
//
// It returns plain values so that callers can look it up through an interface.
func (resp SendResponse) GroupSendDetails() (devices, keyed int, keyID, iteration uint32, phash, serverPHash string, ok bool) {
	d := resp.groupDetails
	if d == nil {
		return
	}
	return d.devices, d.keyed, d.keyID, d.iteration, d.phash, d.serverPHash, true
}

// RetryReceiptObserver is told how an incoming retry receipt ended. outcome is "sent" or the
// reason why nothing was resent. count is 0 if the receipt had no valid count.
type RetryReceiptObserver = func(chat, sender types.JID, id types.MessageID, count int, outcome string)

// SetRetryReceiptObserver sets the function called after each incoming retry receipt. It must be
// called before connecting. The observer must be fast and safe for concurrent use.
func (cli *Client) SetRetryReceiptObserver(observer func(chat, sender types.JID, id types.MessageID, count int, outcome string)) {
	cli.retryReceiptObserver = observer
}

var errRetryMessageNotFound = errors.New("couldn't find message")

func (cli *Client) observeRetryReceipt(receipt *events.Receipt, node *waBinary.Node, outcome string) {
	if cli.retryReceiptObserver == nil {
		return
	}
	defer func() {
		if err := recover(); err != nil {
			cli.Log.Errorf("Retry receipt observer panicked: %v", err)
		}
	}()
	var id types.MessageID
	if len(receipt.MessageIDs) > 0 {
		id = receipt.MessageIDs[0]
	}
	var count int
	if retry, ok := node.GetOptionalChildByTag("retry"); ok {
		ag := retry.AttrGetter()
		count = ag.OptionalInt("count")
		if retryID := ag.OptionalString("id"); retryID != "" {
			id = retryID
		}
	}
	cli.retryReceiptObserver(receipt.Chat, receipt.Sender, id, count, outcome)
}

var staticErrorPrefix = regexp.MustCompile(`^[a-z' ]{1,60}$`)

// retryOutcomeFromError names the reason of a failed retry. Only the constant start of our own
// messages is kept, because the rest can contain JIDs.
func retryOutcomeFromError(err error) string {
	switch {
	case errors.Is(err, errRetryMessageNotFound):
		return "message_not_found"
	case errors.Is(err, ErrNotConnected):
		return "not_connected"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	}
	prefix, _, found := strings.Cut(err.Error(), ":")
	if found && staticErrorPrefix.MatchString(prefix) {
		return strings.ReplaceAll(strings.ReplaceAll(prefix, "'", ""), " ", "_")
	}
	return "error"
}
