package service

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/xuri/excelize/v2"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/tx7do/go-utils/trans"

	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
)

func unix(sec int64) time.Time {
	return time.Unix(sec, 0)
}

func bytesReader(b []byte) *bytes.Reader {
	return bytes.NewReader(b)
}

func TestBuildExportPagingAndTruncation(t *testing.T) {
	// 2500 行数据、每页 1000：应拉 3 页，且 MaxRows=2000 时截断。
	total := 2500
	pages := map[int64]int{}
	opt := ExportOptions[*identityV1.User]{
		FilenameBase: "users",
		SheetName:    "用户",
		Format:       "xlsx",
		MaxRows:      2000,
		Columns: []ExportColumn[*identityV1.User]{
			{"创建时间", func(d *identityV1.User) string { return exportTimestamp(d.CreatedAt) }},
			{"手机号", func(d *identityV1.User) string { return exportStr(d.Mobile) }},
		},
		FetchPage: func(ctx context.Context, page, pageSize int64) ([]*identityV1.User, error) {
			pages[page]++
			out := make([]*identityV1.User, 0, pageSize)
			start := int((page - 1) * pageSize)
			for i := start; i < start+int(pageSize) && i < total; i++ {
				out = append(out, &identityV1.User{
					Id:        trans.Ptr(int64(i + 1)),
					Mobile:    trans.Ptr("138****0000"),
					CreatedAt: timestamppb.New(unix(int64(i))),
				})
			}
			return out, nil
		},
	}

	payload, err := BuildExport(context.Background(), opt)
	if err != nil {
		t.Fatalf("BuildExport: %v", err)
	}
	if !payload.Truncated {
		t.Error("expected truncated=true at MaxRows=2000 with 2500 rows")
	}
	if len(pages) != 3 {
		t.Errorf("expected 3 pages fetched, got %d", len(pages))
	}
	if payload.Mime != "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet" {
		t.Errorf("unexpected mime: %s", payload.Mime)
	}
	if !strings.HasPrefix(payload.Filename, "users-") ||
		!strings.HasSuffix(payload.Filename, ".xlsx") {
		t.Errorf("unexpected filename: %s", payload.Filename)
	}

	// XLSX 回读：标题行 + 2000 数据行，最后一行是第 2000 条（id=2000 → 时间锚 1999s）。
	f, err := excelize.OpenReader(bytesReader(payload.Data))
	if err != nil {
		t.Fatalf("open xlsx: %v", err)
	}
	defer f.Close()
	rows, err := f.GetRows("用户")
	if err != nil {
		t.Fatalf("get rows: %v", err)
	}
	if len(rows) != 2001 {
		t.Fatalf("expected 2001 rows (header+2000), got %d", len(rows))
	}
	if rows[0][0] != "创建时间" || rows[0][1] != "手机号" {
		t.Errorf("unexpected header: %v", rows[0])
	}
	if rows[1][1] != "138****0000" {
		t.Errorf("unexpected first data row: %v", rows[1])
	}
}

func TestBuildExportCSVSanitizeAndBOM(t *testing.T) {
	opt := ExportOptions[*identityV1.User]{
		FilenameBase: "t",
		Format:       "csv",
		Columns: []ExportColumn[*identityV1.User]{
			{"昵称", func(d *identityV1.User) string { return exportStr(d.Nickname) }},
			{"描述", func(d *identityV1.User) string { return exportStr(d.Description) }},
		},
		FetchPage: func(ctx context.Context, page, pageSize int64) ([]*identityV1.User, error) {
			return []*identityV1.User{
				{Nickname: trans.Ptr("=cmd|'/c calc'!A0"), Description: trans.Ptr("-1 行失败")},
			}, nil
		},
	}
	payload, err := BuildExport(context.Background(), opt)
	if err != nil {
		t.Fatalf("BuildExport: %v", err)
	}
	text := string(payload.Data)
	// UTF-8 BOM = EF BB BF（不在源码里写不可见字符）
	if len(payload.Data) < 3 || payload.Data[0] != 0xEF || payload.Data[1] != 0xBB || payload.Data[2] != 0xBF {
		t.Error("CSV must start with UTF-8 BOM")
	}
	if !strings.Contains(text, "'=cmd") || !strings.Contains(text, "'-1 行失败") {
		t.Errorf("formula-injection guard missing: %q", text)
	}
	if payload.Mime != "text/csv; charset=utf-8" {
		t.Errorf("unexpected mime: %s", payload.Mime)
	}
}

func TestExportValueHelpers(t *testing.T) {
	if exportStr(nil) != "" || exportUint32(nil) != "" ||
		exportEnumText[identityV1.User_Status](nil) != "" {
		t.Error("nil pointers must export as empty string")
	}
	if exportEnumText[identityV1.User_Status](trans.Ptr(identityV1.User_NORMAL)) != "NORMAL" {
		t.Error("enum must export raw name")
	}
	if exportTimestamp(nil) != "" {
		t.Error("nil timestamp must export as empty string")
	}
	if exportInt64(nil) != "" || exportInt64(trans.Ptr(int64(42))) != "42" {
		t.Error("exportInt64 mismatch")
	}
	if exportBool(nil) != "" || exportBool(trans.Ptr(true)) != "true" || exportBool(trans.Ptr(false)) != "false" {
		t.Error("exportBool mismatch")
	}
	if exportUint32(trans.Ptr(uint32(7))) != "7" {
		t.Error("exportUint32 mismatch")
	}
}

func TestBuildExportErrorAndCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := BuildExport(ctx, ExportOptions[int]{
		FilenameBase: "cancel",
		FetchPage:    func(context.Context, int64, int64) ([]int, error) { return nil, nil },
	})
	if err == nil {
		t.Fatal("expected context canceled error")
	}

	_, err = BuildExport(context.Background(), ExportOptions[int]{
		FilenameBase: "err",
		FetchPage:    func(context.Context, int64, int64) ([]int, error) { return nil, context.DeadlineExceeded },
	})
	if err == nil {
		t.Fatal("expected fetch error")
	}
}
