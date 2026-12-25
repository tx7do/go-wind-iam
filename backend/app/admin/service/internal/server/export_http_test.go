package server

import (
	"context"
	"errors"
	nethttp "net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/go-kratos/kratos/v2/middleware"
	kratoshttp "github.com/go-kratos/kratos/v2/transport/http"
	"github.com/stretchr/testify/require"

	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"

	"go-wind-iam/app/admin/service/internal/service"
)

type stubExportHTTPContext struct {
	kratoshttp.Context
	query url.Values
	rw    *httptest.ResponseRecorder
	mw    func(next middleware.Handler) middleware.Handler
}

func (c *stubExportHTTPContext) Query() url.Values { return c.query }
func (c *stubExportHTTPContext) Response() nethttp.ResponseWriter {
	if c.rw == nil {
		return nil
	}
	return c.rw
}
func (c *stubExportHTTPContext) Result(code int, v interface{}) error {
	if c.rw != nil {
		c.rw.WriteHeader(code)
	}
	return nil
}
func (c *stubExportHTTPContext) Deadline() (time.Time, bool) { return time.Time{}, false }
func (c *stubExportHTTPContext) Done() <-chan struct{}             { return nil }
func (c *stubExportHTTPContext) Err() error                        { return nil }
func (c *stubExportHTTPContext) Value(any) any                     { return nil }
func (c *stubExportHTTPContext) Middleware(h middleware.Handler) middleware.Handler {
	if c.mw != nil {
		return c.mw(h)
	}
	return h
}

func TestBindExportRequest(t *testing.T) {
	ctx := &stubExportHTTPContext{
		query: url.Values{
			"query":   []string{`{"username":"alice"}`},
			"orderBy": []string{"-created_at"},
			"format":  []string{"csv"},
		},
	}
	req, format := bindExportRequest(ctx)
	require.Equal(t, "csv", format)
	require.Equal(t, `{"username":"alice"}`, req.GetQuery())
	require.Equal(t, "-created_at", req.GetOrderBy())

	// 默认 format 为 xlsx
	emptyCtx := &stubExportHTTPContext{query: url.Values{}}
	req2, format2 := bindExportRequest(emptyCtx)
	require.Equal(t, "xlsx", format2)
	require.Equal(t, "", req2.GetQuery())
	require.Equal(t, "", req2.GetOrderBy())
}

func TestWriteExport(t *testing.T) {
	rw := httptest.NewRecorder()
	ctx := &stubExportHTTPContext{rw: rw}
	err := writeExport(ctx, &service.ExportPayload{
		Filename:  "audit.csv",
		Mime:      "text/csv; charset=utf-8",
		Data:      []byte("a,b\n1,2\n"),
		Truncated: true,
	})
	require.NoError(t, err)
	require.Equal(t, 200, rw.Code)
	require.Equal(t, "text/csv; charset=utf-8", rw.Header().Get("Content-Type"))
	require.Equal(t, `attachment; filename="audit.csv"`, rw.Header().Get("Content-Disposition"))
	require.Equal(t, "true", rw.Header().Get("X-Export-Truncated"))
	require.Equal(t, "8", rw.Header().Get("Content-Length"))
	require.Equal(t, "a,b\n1,2\n", rw.Body.String())

	// nil response writer 走 500
	nilCtx := &stubExportHTTPContext{rw: nil}
	require.NoError(t, writeExport(nilCtx, &service.ExportPayload{}))
}

func TestHandleExport(t *testing.T) {
	rw := httptest.NewRecorder()
	ctx := &stubExportHTTPContext{
		query: url.Values{"format": []string{"csv"}},
		rw:    rw,
	}
	err := handleExport(ctx, OperationLoginAuditLogServiceExport, func(_ context.Context, _ *paginationV1.PagingRequest, format string) (*service.ExportPayload, error) {
		require.Equal(t, "csv", format)
		return &service.ExportPayload{Filename: "login.csv", Mime: "text/csv", Data: []byte("ok")}, nil
	})
	require.NoError(t, err)
	require.Equal(t, "ok", rw.Body.String())

	wantErr := errors.New("denied")
	err = handleExport(ctx, OperationLoginAuditLogServiceExport, func(context.Context, *paginationV1.PagingRequest, string) (*service.ExportPayload, error) {
		return nil, wantErr
	})
	require.ErrorIs(t, err, wantErr)
}

func TestRegisterExportRoutes(t *testing.T) {
	srv := kratoshttp.NewServer()
	require.NotPanics(t, func() {
		registerExportRoutes(srv, nil, nil, nil, nil, nil)
	})
}
