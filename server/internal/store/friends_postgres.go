// Friend queries for PostgreSQL; see friends.go.

package store

import (
	"context"

	"github.com/Ivorisnoob/koda-cloud/server/internal/store/postgres/pgdb"
)

func (s pgQueries) putCard(ctx context.Context, accountID, card, signature, aikPublic []byte, updatedMs int64) error {
	return s.q.PutCard(ctx, pgdb.PutCardParams{AccountID: accountID, Card: card, Signature: signature, AikPublic: aikPublic, UpdatedMs: updatedMs})
}

func (s pgQueries) getCard(ctx context.Context, accountID []byte) (cardRow, error) {
	r, err := s.q.GetCard(ctx, accountID)
	return cardRow(r), pgNotFound(err)
}

func (s pgQueries) listHandoverLinks(ctx context.Context, accountID []byte, maxRows int32) ([]handoverRow, error) {
	rows, err := s.q.ListHandoverLinks(ctx, pgdb.ListHandoverLinksParams{AccountID: accountID, MaxRows: maxRows})
	return mapRows(rows, err, func(r pgdb.ListHandoverLinksRow) handoverRow { return handoverRow(r) })
}

func (s pgQueries) getUsernameOf(ctx context.Context, accountID []byte) (string, error) {
	v, err := s.q.GetUsernameOf(ctx, accountID)
	return v, pgNotFound(err)
}

func (s pgQueries) getUsernameAccount(ctx context.Context, username string) ([]byte, error) {
	v, err := s.q.GetUsernameAccount(ctx, username)
	return v, pgNotFound(err)
}

func (s pgQueries) lockUsername(ctx context.Context, username string) (usernameRow, error) {
	r, err := s.q.LockUsername(ctx, username)
	return usernameRow{r.AccountID, pgIntPtr(r.HeldUntilMs)}, pgNotFound(err)
}

func (s pgQueries) insertUsername(ctx context.Context, username string, accountID []byte) error {
	return s.q.InsertUsername(ctx, pgdb.InsertUsernameParams{Username: username, AccountID: accountID})
}

func (s pgQueries) takeUsername(ctx context.Context, username string, accountID []byte) (int64, error) {
	return s.q.TakeUsername(ctx, pgdb.TakeUsernameParams{AccountID: accountID, Username: username})
}

func (s pgQueries) holdUsername(ctx context.Context, accountID []byte, heldUntilMs int64) (int64, error) {
	return s.q.HoldUsername(ctx, pgdb.HoldUsernameParams{HeldUntilMs: pgInt8(heldUntilMs), AccountID: accountID})
}

func (s pgQueries) disownUsernames(ctx context.Context, accountID []byte) error {
	return s.q.DisownUsernames(ctx, accountID)
}

func (s pgQueries) insertInvite(ctx context.Context, r inviteRow) error {
	return s.q.InsertInvite(ctx, pgdb.InsertInviteParams(r))
}

func (s pgQueries) getInvite(ctx context.Context, id []byte) (inviteRow, error) {
	r, err := s.q.GetInvite(ctx, id)
	return inviteRow(r), pgNotFound(err)
}

func (s pgQueries) listOpenInvites(ctx context.Context, inviterAccountID []byte, nowMs int64) ([]inviteRow, error) {
	rows, err := s.q.ListOpenInvites(ctx, pgdb.ListOpenInvitesParams{InviterAccountID: inviterAccountID, NowMs: nowMs})
	return mapRows(rows, err, func(r pgdb.Invite) inviteRow { return inviteRow(r) })
}

func (s pgQueries) useInvite(ctx context.Context, id []byte, nowMs int64) (int64, error) {
	return s.q.UseInvite(ctx, pgdb.UseInviteParams{ID: id, NowMs: nowMs})
}

func (s pgQueries) deleteInvite(ctx context.Context, id, inviterAccountID []byte) (int64, error) {
	return s.q.DeleteInvite(ctx, pgdb.DeleteInviteParams{ID: id, InviterAccountID: inviterAccountID})
}

func (s pgQueries) insertFriendRequest(ctx context.Context, id, fromAccountID, toAccountID []byte, toUsername string, sealed []byte, createdMs int64, declinedMs *int64) error {
	return s.q.InsertFriendRequest(ctx, pgdb.InsertFriendRequestParams{ID: id, FromAccountID: fromAccountID, ToAccountID: toAccountID, ToUsername: toUsername, Sealed: sealed, CreatedMs: createdMs, DeclinedMs: pgInt8Ptr(declinedMs)})
}

func (s pgQueries) getFriendRequest(ctx context.Context, id []byte) (requestRow, error) {
	r, err := s.q.GetFriendRequest(ctx, id)
	return requestRow{r.ID, r.FromAccountID, r.ToAccountID, r.Sealed, r.CreatedMs, pgIntPtr(r.DeclinedMs), r.Withdrawn}, pgNotFound(err)
}

func (s pgQueries) getFriendRequestBetween(ctx context.Context, fromAccountID, toAccountID []byte) (requestRow, error) {
	r, err := s.q.GetFriendRequestBetween(ctx, pgdb.GetFriendRequestBetweenParams{FromAccountID: fromAccountID, ToAccountID: toAccountID})
	return requestRow{r.ID, r.FromAccountID, r.ToAccountID, r.Sealed, r.CreatedMs, pgIntPtr(r.DeclinedMs), r.Withdrawn}, pgNotFound(err)
}

func (s pgQueries) deleteFriendRequest(ctx context.Context, id []byte) error {
	return s.q.DeleteFriendRequest(ctx, id)
}

func (s pgQueries) declineFriendRequest(ctx context.Context, id []byte, declinedMs int64) error {
	return s.q.DeclineFriendRequest(ctx, pgdb.DeclineFriendRequestParams{DeclinedMs: pgInt8(declinedMs), ID: id})
}

func (s pgQueries) withdrawFriendRequest(ctx context.Context, id []byte) error {
	return s.q.WithdrawFriendRequest(ctx, id)
}

func (s pgQueries) listOutgoingRequests(ctx context.Context, fromAccountID []byte, sinceMs int64) ([]outgoingRow, error) {
	rows, err := s.q.ListOutgoingRequests(ctx, pgdb.ListOutgoingRequestsParams{FromAccountID: fromAccountID, SinceMs: sinceMs})
	return mapRows(rows, err, func(r pgdb.ListOutgoingRequestsRow) outgoingRow { return outgoingRow(r) })
}

func (s pgQueries) listIncomingRequests(ctx context.Context, toAccountID []byte, sinceMs int64, maxRows, skip int32) ([]incomingRow, error) {
	rows, err := s.q.ListIncomingRequests(ctx, pgdb.ListIncomingRequestsParams{ToAccountID: toAccountID, SinceMs: sinceMs, Skip: skip, MaxRows: maxRows})
	return mapRows(rows, err, func(r pgdb.ListIncomingRequestsRow) incomingRow {
		return incomingRow{r.ID, r.FromAccountID, r.Sealed, r.CreatedMs, r.Username.String}
	})
}

func (s pgQueries) insertFriendship(ctx context.Context, accountID, friendAccountID []byte, createdMs int64, requestID, hello []byte) error {
	return s.q.InsertFriendship(ctx, pgdb.InsertFriendshipParams{AccountID: accountID, FriendAccountID: friendAccountID, CreatedMs: createdMs, RequestID: requestID, Hello: hello})
}

func (s pgQueries) getFriendship(ctx context.Context, accountID, friendAccountID []byte) (friendshipRow, error) {
	r, err := s.q.GetFriendship(ctx, pgdb.GetFriendshipParams{AccountID: accountID, FriendAccountID: friendAccountID})
	return friendshipRow(r), pgNotFound(err)
}

func (s pgQueries) getAcceptedRequest(ctx context.Context, friendAccountID, requestID []byte) ([]byte, error) {
	v, err := s.q.GetAcceptedRequest(ctx, pgdb.GetAcceptedRequestParams{FriendAccountID: friendAccountID, RequestID: requestID})
	return v, pgNotFound(err)
}

func (s pgQueries) deleteFriendship(ctx context.Context, accountID, friendAccountID []byte) (int64, error) {
	return s.q.DeleteFriendship(ctx, pgdb.DeleteFriendshipParams{AccountID: accountID, FriendAccountID: friendAccountID})
}

func (s pgQueries) setFriendHello(ctx context.Context, accountID, friendAccountID, hello []byte) (int64, error) {
	return s.q.SetFriendHello(ctx, pgdb.SetFriendHelloParams{Hello: hello, AccountID: accountID, FriendAccountID: friendAccountID})
}

func (s pgQueries) countFriends(ctx context.Context, accountID []byte) (int64, error) {
	v, err := s.q.CountFriends(ctx, accountID)
	return v, pgNotFound(err)
}

func (s pgQueries) listFriendIDs(ctx context.Context, accountID []byte) ([][]byte, error) {
	return s.q.ListFriendIDs(ctx, accountID)
}

func (s pgQueries) listFriends(ctx context.Context, accountID []byte) ([]friendRow, error) {
	rows, err := s.q.ListFriends(ctx, accountID)
	return mapRows(rows, err, func(r pgdb.ListFriendsRow) friendRow {
		return friendRow{r.FriendAccountID, r.CreatedMs, r.ChainSeq, r.Username.String}
	})
}

func (s pgQueries) listFriendHellos(ctx context.Context, accountID []byte, maxRows, skip int32) ([]helloRow, error) {
	rows, err := s.q.ListFriendHellos(ctx, pgdb.ListFriendHellosParams{AccountID: accountID, Skip: skip, MaxRows: maxRows})
	return mapRows(rows, err, func(r pgdb.ListFriendHellosRow) helloRow { return helloRow(r) })
}

func (s pgQueries) insertBlock(ctx context.Context, blockerAccountID, blockedAccountID []byte, createdMs int64) error {
	return s.q.InsertBlock(ctx, pgdb.InsertBlockParams{BlockerAccountID: blockerAccountID, BlockedAccountID: blockedAccountID, CreatedMs: createdMs})
}

func (s pgQueries) deleteBlock(ctx context.Context, blockerAccountID, blockedAccountID []byte) (int64, error) {
	return s.q.DeleteBlock(ctx, pgdb.DeleteBlockParams{BlockerAccountID: blockerAccountID, BlockedAccountID: blockedAccountID})
}

func (s pgQueries) countBlock(ctx context.Context, blockerAccountID, blockedAccountID []byte) (int64, error) {
	v, err := s.q.CountBlock(ctx, pgdb.CountBlockParams{BlockerAccountID: blockerAccountID, BlockedAccountID: blockedAccountID})
	return v, pgNotFound(err)
}

func (s pgQueries) listBlocks(ctx context.Context, blockerAccountID []byte) ([][]byte, error) {
	return s.q.ListBlocks(ctx, blockerAccountID)
}
