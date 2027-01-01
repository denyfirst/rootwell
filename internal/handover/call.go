package handover

import (
	"bufio"
	"context"
	"errors"
	"net"
	"time"
)

const (
	// Socket is where the program is reached in Rootwell's container.
	Socket = "/delivery/socket"
	// patience is how long an answer may take. The program gives up before.
	patience = 5 * time.Minute
)

// ErrNobody says that no program answers: it was never set up, or it does not run.
var ErrNobody = errors.New("nothing on the server takes certificates")

// ErrNoAnswer says that a program took the request, and ended without a word.
var ErrNoAnswer = errors.New("the program on the server ended without an answer")

// Call asks the program behind the socket at path, and returns what it says.
func Call(ctx context.Context, path string, q Request) (Answer, error) {
	q.Version = Version
	if !q.valid() {
		return Answer{}, ErrMalformed
	}
	ctx, cancel := context.WithTimeout(ctx, patience)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		if ctx.Err() != nil {
			return Answer{}, ctx.Err()
		}
		return Answer{}, ErrNobody
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	var a Answer
	err = write(conn, q)
	if err == nil {
		err = conn.(*net.UnixConn).CloseWrite()
	}
	// One that hangs up on a request may have said why.
	in := bufio.NewReader(conn)
	_, none := in.Peek(1)
	if readErr := read(in, MaxAnswer, &a); readErr != nil {
		if ctx.Err() != nil {
			return Answer{}, ctx.Err()
		}
		if none != nil || err != nil {
			return Answer{}, ErrNoAnswer
		}
		return Answer{}, ErrMalformed
	}
	if !a.valid(q.Do) {
		return Answer{}, ErrMalformed
	}
	return a, nil
}
