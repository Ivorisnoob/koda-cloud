// Friend queries for SQLite; see friends.go.

package store

import (
	"context"

	"github.com/Ivorisnoob/koda-cloud/server/internal/store/sqlite/sqlitedb"
)

func (s sqliteQueries) putCard(ctx context.Context, accountID, card, signature, aikPublic []byte, updatedMs int64) error {
	return s.q.PutCard(ctx, sqlitedb.PutCardParams{AccountID: accountID, Card: card, Signature: signature, AikPublic: aikPublic, UpdatedMs: updatedMs})
}

func (s sqliteQueries) getCard(ctx context.Context, accountID []byte) (cardRow, error) {
	r, err := s.q.GetCard(ctx, accountID)
	return cardRow(r), notFound(err)
}

func (s sqliteQueries) listHandoverLinks(ctx context.Context, accountID []byte, maxRows int32) ([]handoverRow, error) {
	rows, err := s.q.ListHandoverLinks(ctx, sqlitedb.ListHandoverLinksParams{AccountID: accountID, MaxRows: int64(maxRows)})
	return mapRows(rows, err, func(r sqlitedb.ListHandoverLinksRow) handoverRow { return handoverRow(r) })
}

func (s sqliteQueries) getUsernameOf(ctx context.Context, accountID []byte) (string, error) {
	v, err := s.q.GetUsernameOf(ctx, accountID)
	return v, notFound(err)
}

func (s sqliteQueries) getUsernameAccount(ctx context.Context, username string) ([]byte, error) {
	v, err := s.q.GetUsernameAccount(ctx, username)
	return v, notFound(err)
}

func (s sqliteQueries) lockUsername(ctx context.Context, username string) (usernameRow, error) {
	r, err := s.q.LockUsername(ctx, username)
	return usernameRow{r.AccountID, intPtr(r.HeldUntilMs)}, notFound(err)
}

func (s sqliteQueries) insertUsername(ctx context.Context, username string, accountID []byte) error {
	return s.q.InsertUsername(ctx, sqlitedb.InsertUsernameParams{Username: username, AccountID: accountID})
}

func (s sqliteQueries) takeUsername(ctx context.Context, username string, accountID []byte) (int64, error) {
	return s.q.TakeUsername(ctx, sqlitedb.TakeUsernameParams{AccountID: accountID, Username: username})
}

func (s sqliteQueries) holdUsername(ctx context.Context, accountID []byte, heldUntilMs int64) (int64, error) {
	return s.q.HoldUsername(ctx, sqlitedb.HoldUsernameParams{HeldUntilMs: nullInt(heldUntilMs), AccountID: accountID})
}

func (s sqliteQueries) disownUsernames(ctx context.Context, accountID []byte) error {
	return s.q.DisownUsernames(ctx, accountID)
}

func (s sqliteQueries) insertInvite(ctx context.Context, r inviteRow) error {
	return s.q.InsertInvite(ctx, sqlitedb.InsertInviteParams(r))
}

func (s sqliteQueries) getInvite(ctx context.Context, id []byte) (inviteRow, error) {
	r, err := s.q.GetInvite(ctx, id)
	return inviteRow(r), notFound(err)
}

func (s sqliteQueries) listOpenInvites(ctx context.Context, inviterAccountID []byte, nowMs int64) ([]inviteRow, error) {
	rows, err := s.q.ListOpenInvites(ctx, sqlitedb.ListOpenInvitesParams{InviterAccountID: inviterAccountID, NowMs: nowMs})
	return mapRows(rows, err, func(r sqlitedb.Invite) inviteRow { return inviteRow(r) })
}

func (s sqliteQueries) useInvite(ctx context.Context, id []byte, nowMs int64) (int64, error) {
	return s.q.UseInvite(ctx, sqlitedb.UseInviteParams{ID: id, NowMs: nowMs})
}

func (s sqliteQueries) deleteInvite(ctx context.Context, id, inviterAccountID []byte) (int64, error) {
	return s.q.DeleteInvite(ctx, sqlitedb.DeleteInviteParams{ID: id, InviterAccountID: inviterAccountID})
}

func (s sqliteQueries) insertFriendRequest(ctx context.Context, id, fromAccountID, toAccountID []byte, toUsername string, sealed []byte, createdMs int64, declinedMs *int64) error {
	return s.q.InsertFriendRequest(ctx, sqlitedb.InsertFriendRequestParams{ID: id, FromAccountID: fromAccountID, ToAccountID: toAccountID, ToUsername: toUsername, Sealed: sealed, CreatedMs: createdMs, DeclinedMs: nullIntPtr(declinedMs)})
}

func (s sqliteQueries) getFriendRequest(ctx context.Context, id []byte) (requestRow, error) {
	r, err := s.q.GetFriendRequest(ctx, id)
	return requestRow{r.ID, r.FromAccountID, r.ToAccountID, r.Sealed, r.CreatedMs, intPtr(r.DeclinedMs), r.Withdrawn}, notFound(err)
}

func (s sqliteQueries) getFriendRequestBetween(ctx context.Context, fromAccountID, toAccountID []byte) (requestRow, error) {
	r, err := s.q.GetFriendRequestBetween(ctx, sqlitedb.GetFriendRequestBetweenParams{FromAccountID: fromAccountID, ToAccountID: toAccountID})
	return requestRow{r.ID, r.FromAccountID, r.ToAccountID, r.Sealed, r.CreatedMs, intPtr(r.DeclinedMs), r.Withdrawn}, notFound(err)
}

func (s sqliteQueries) deleteFriendRequest(ctx context.Context, id []byte) error {
	return s.q.DeleteFriendRequest(ctx, id)
}

func (s sqliteQueries) declineFriendRequest(ctx context.Context, id []byte, declinedMs int64) error {
	return s.q.DeclineFriendRequest(ctx, sqlitedb.DeclineFriendRequestParams{DeclinedMs: nullInt(declinedMs), ID: id})
}

func (s sqliteQueries) withdrawFriendRequest(ctx context.Context, id []byte) error {
	return s.q.WithdrawFriendRequest(ctx, id)
}

func (s sqliteQueries) listOutgoingRequests(ctx context.Context, fromAccountID []byte, sinceMs int64) ([]outgoingRow, error) {
	rows, err := s.q.ListOutgoingRequests(ctx, sqlitedb.ListOutgoingRequestsParams{FromAccountID: fromAccountID, SinceMs: sinceMs})
	return mapRows(rows, err, func(r sqlitedb.ListOutgoingRequestsRow) outgoingRow { return outgoingRow(r) })
}

func (s sqliteQueries) listIncomingRequests(ctx context.Context, toAccountID []byte, sinceMs int64, maxRows, skip int32) ([]incomingRow, error) {
	rows, err := s.q.ListIncomingRequests(ctx, sqlitedb.ListIncomingRequestsParams{ToAccountID: toAccountID, SinceMs: sinceMs, Skip: int64(skip), MaxRows: int64(maxRows)})
	return mapRows(rows, err, func(r sqlitedb.ListIncomingRequestsRow) incomingRow {
		return incomingRow{r.ID, r.FromAccountID, r.Sealed, r.CreatedMs, r.Username.String}
	})
}

func (s sqliteQueries) insertFriendship(ctx context.Context, accountID, friendAccountID []byte, createdMs int64, requestID, hello []byte) error {
	return s.q.InsertFriendship(ctx, sqlitedb.InsertFriendshipParams{AccountID: accountID, FriendAccountID: friendAccountID, CreatedMs: createdMs, RequestID: requestID, Hello: hello})
}

func (s sqliteQueries) getFriendship(ctx context.Context, accountID, friendAccountID []byte) (friendshipRow, error) {
	r, err := s.q.GetFriendship(ctx, sqlitedb.GetFriendshipParams{AccountID: accountID, FriendAccountID: friendAccountID})
	return friendshipRow(r), notFound(err)
}

func (s sqliteQueries) getAcceptedRequest(ctx context.Context, friendAccountID, requestID []byte) ([]byte, error) {
	v, err := s.q.GetAcceptedRequest(ctx, sqlitedb.GetAcceptedRequestParams{FriendAccountID: friendAccountID, RequestID: requestID})
	return v, notFound(err)
}

func (s sqliteQueries) deleteFriendship(ctx context.Context, accountID, friendAccountID []byte) (int64, error) {
	return s.q.DeleteFriendship(ctx, sqlitedb.DeleteFriendshipParams{AccountID: accountID, FriendAccountID: friendAccountID})
}

func (s sqliteQueries) setFriendHello(ctx context.Context, accountID, friendAccountID, hello []byte) (int64, error) {
	return s.q.SetFriendHello(ctx, sqlitedb.SetFriendHelloParams{Hello: hello, AccountID: accountID, FriendAccountID: friendAccountID})
}

func (s sqliteQueries) countFriends(ctx context.Context, accountID []byte) (int64, error) {
	v, err := s.q.CountFriends(ctx, accountID)
	return v, notFound(err)
}

func (s sqliteQueries) listFriendIDs(ctx context.Context, accountID []byte) ([][]byte, error) {
	return s.q.ListFriendIDs(ctx, accountID)
}

func (s sqliteQueries) listFriends(ctx context.Context, accountID []byte) ([]friendRow, error) {
	rows, err := s.q.ListFriends(ctx, accountID)
	return mapRows(rows, err, func(r sqlitedb.ListFriendsRow) friendRow {
		return friendRow{r.FriendAccountID, r.CreatedMs, r.ChainSeq, r.Username.String}
	})
}

func (s sqliteQueries) listFriendHellos(ctx context.Context, accountID []byte, maxRows, skip int32) ([]helloRow, error) {
	rows, err := s.q.ListFriendHellos(ctx, sqlitedb.ListFriendHellosParams{AccountID: accountID, Skip: int64(skip), MaxRows: int64(maxRows)})
	return mapRows(rows, err, func(r sqlitedb.ListFriendHellosRow) helloRow { return helloRow(r) })
}

func (s sqliteQueries) insertBlock(ctx context.Context, blockerAccountID, blockedAccountID []byte, createdMs int64) error {
	return s.q.InsertBlock(ctx, sqlitedb.InsertBlockParams{BlockerAccountID: blockerAccountID, BlockedAccountID: blockedAccountID, CreatedMs: createdMs})
}

func (s sqliteQueries) deleteBlock(ctx context.Context, blockerAccountID, blockedAccountID []byte) (int64, error) {
	return s.q.DeleteBlock(ctx, sqlitedb.DeleteBlockParams{BlockerAccountID: blockerAccountID, BlockedAccountID: blockedAccountID})
}

func (s sqliteQueries) countBlock(ctx context.Context, blockerAccountID, blockedAccountID []byte) (int64, error) {
	v, err := s.q.CountBlock(ctx, sqlitedb.CountBlockParams{BlockerAccountID: blockerAccountID, BlockedAccountID: blockedAccountID})
	return v, notFound(err)
}

func (s sqliteQueries) listBlocks(ctx context.Context, blockerAccountID []byte) ([][]byte, error) {
	return s.q.ListBlocks(ctx, blockerAccountID)
}
