package service

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/tx7do/go-utils/trans"

	notificationV1 "go-wind-iam/api/gen/go/notification/service/v1"
)

// ── renderTemplate（通知模板渲染;占位符 {{name}} 语法）──

// TestRenderTemplate_Basic 正常替换、多占位符、相邻占位。
func TestRenderTemplate_Basic(t *testing.T) {
	out, err := renderTemplate("Hello {{name}}, code {{code}}", map[string]string{
		"name": "Alice", "code": "123456",
	})
	require.NoError(t, err)
	require.Equal(t, "Hello Alice, code 123456", out)

	// 同名占位多次出现
	out, err = renderTemplate("{{v}}-{{v}}", map[string]string{"v": "x"})
	require.NoError(t, err)
	require.Equal(t, "x-x", out)
}

// TestRenderTemplate_NoVars 空变量集:纯文本原样;引用了占位符则报错。
func TestRenderTemplate_NoVars(t *testing.T) {
	out, err := renderTemplate("plain text", nil)
	require.NoError(t, err)
	require.Equal(t, "plain text", out)

	_, err = renderTemplate("hello {{name}}", nil)
	require.Error(t, err, "空变量集引用占位符必须报错(建模板时的语法试渲染)")
	require.Contains(t, err.Error(), "{{name}}")

	// 空模板
	out, err = renderTemplate("", map[string]string{"a": "b"})
	require.NoError(t, err)
	require.Empty(t, out)
}

// TestRenderTemplate_EdgeCases 空占位/未闭合/缺值/占位名带空格。
func TestRenderTemplate_EdgeCases(t *testing.T) {
	// 未闭合的 {{ 按原文保留
	out, err := renderTemplate("abc {{unclosed", map[string]string{"a": "b"})
	require.NoError(t, err)
	require.Equal(t, "abc {{unclosed", out)

	// 空占位 {{ }} 按原文保留
	out, err = renderTemplate("a {{ }} b", map[string]string{"a": "b"})
	require.NoError(t, err)
	require.Equal(t, "a {{ }} b", out)

	// 占位名带空格被 Trim
	out, err = renderTemplate("hi {{ name }}!", map[string]string{"name": "X"})
	require.NoError(t, err)
	require.Equal(t, "hi X!", out)

	// 缺值报错
	_, err = renderTemplate("hi {{missing}}", map[string]string{"other": "v"})
	require.Error(t, err)
	require.Contains(t, err.Error(), "{{missing}}")
}

// ── 静音窗口（通知偏好）──

func quietPref(enabled bool, start, end int32) *notificationV1.NotificationPreference {
	return &notificationV1.NotificationPreference{
		QuietEnabled:     &enabled,
		QuietStartMinute: &start,
		QuietEndMinute:   &end,
	}
}

// TestValidateQuietWindow 校验层:分钟越界/零宽窗口拒绝,合法值通过。
func TestValidateQuietWindow(t *testing.T) {
	require.NoError(t, validateQuietWindow(true, 1320, 480)) // 22:00-08:00 跨零点
	require.NoError(t, validateQuietWindow(true, 600, 700))  // 10:00-11:40
	require.NoError(t, validateQuietWindow(false, 600, 600)) // 关闭时零宽放行
	require.Error(t, validateQuietWindow(false, -5, 700), "分钟范围校验不受启用开关影响")

	require.Error(t, validateQuietWindow(true, -1, 700))
	require.Error(t, validateQuietWindow(true, 0, 1440)) // 上界 1439
	require.Error(t, validateQuietWindow(true, 600, 600), "启用态零宽窗口拒绝")
}

// TestInQuietWindow 判定层:未启用/nil 恒 false;线性与跨零点窗口;零宽不静音。
func TestInQuietWindow(t *testing.T) {
	mk := func(h, m int) time.Time { return time.Date(2026, 1, 1, h, m, 0, 0, time.Local) }

	// nil / 未启用
	require.False(t, inQuietWindow(nil, mk(23, 0)))
	require.False(t, inQuietWindow(quietPref(false, 1320, 480), mk(23, 0)))

	// 线性窗口 10:00-11:40
	pref := quietPref(true, 600, 700)
	require.True(t, inQuietWindow(pref, mk(10, 0)))
	require.True(t, inQuietWindow(pref, mk(11, 39)))
	require.False(t, inQuietWindow(pref, mk(11, 40)), "end 开区间")
	require.False(t, inQuietWindow(pref, mk(9, 59)))

	// 跨零点窗口 22:00-08:00
	night := quietPref(true, 1320, 480)
	require.True(t, inQuietWindow(night, mk(22, 0)))
	require.True(t, inQuietWindow(night, mk(23, 30)))
	require.True(t, inQuietWindow(night, mk(0, 0)))
	require.True(t, inQuietWindow(night, mk(7, 59)))
	require.False(t, inQuietWindow(night, mk(8, 0)), "end 开区间")
	require.False(t, inQuietWindow(night, mk(12, 0)))

	// 零宽窗口不静音
	require.False(t, inQuietWindow(quietPref(true, 600, 600), mk(10, 30)))
}

// TestQuietPrefPointerHelper 静音偏好构造辅助(表驱动时的短路守卫)。
func TestQuietPrefPointerHelper(t *testing.T) {
	pref := quietPref(true, 1, 2)
	require.True(t, pref.GetQuietEnabled())
	require.EqualValues(t, 1, pref.GetQuietStartMinute())
	require.EqualValues(t, 2, pref.GetQuietEndMinute())
	require.NotNil(t, trans.Ptr(true))
}
