package data

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/redis/go-redis/v9"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
)

// 自适应风控的信号存储。
//
// pkg/risk 只做纯评分（信号 → 分值 → 判定），信号本身（同账号短窗口内的
// 来源 IP 集合、最近一次成功登录的 IP / UserAgent）存在 Redis 里。
// 这些信号都是「登录行为画像」，不属于账号事实，因此 TTL 自动过期即可，
// 不需要清理任务。
const (
	// riskIPSetKeyFmt 同账号短窗口内出现过的来源 IP 集合：risk:ips:<tenant>:<username>
	riskIPSetKeyFmt = "risk:ips:%d:%s"
	// riskLastLoginKeyFmt 最近一次成功登录的画像：risk:last:<tenant>:<username>（JSON）
	riskLastLoginKeyFmt = "risk:last:%d:%s"

	// riskIPWindow 来源 IP 集合的观察窗口。
	riskIPWindow = 30 * time.Minute
	// riskLastLoginTTL 最近登录画像的保留时长。
	riskLastLoginTTL = 30 * 24 * time.Hour
	// riskIPSetMax 集合最多保留的 IP 数（避免被刷爆）。
	riskIPSetMax = 32
)

// LastLoginProfile 最近一次成功登录的画像。
type LastLoginProfile struct {
	IP        string `json:"ip"`
	UserAgent string `json:"ua"`
	// DeviceFingerprint 最近一次成功登录上报的设备指纹（device_id，可空；
	// 旧数据三段编码没有该字段，解析为空串后走 UA 兜底比较）。
	DeviceFingerprint string `json:"-"`
	// Country 最近一次成功登录的来源国家（geoip 归属；旧五段前的编码没有
	// 该字段，解析为空串后不判地理速达）。
	Country string    `json:"-"`
	At      time.Time `json:"at"`
}

// LoginRiskCache 登录风控信号存储（Redis）。
type LoginRiskCache struct {
	log *log.Helper
	rdb *redis.Client
}

func NewLoginRiskCache(ctx *bootstrap.Context, rdb *redis.Client) *LoginRiskCache {
	return &LoginRiskCache{
		log: ctx.NewLoggerHelper("login-risk/cache"),
		rdb: rdb,
	}
}

// RecordIP 记录一次登录尝试的来源 IP（写入短窗口集合），返回当前集合大小。
// 用于「同账号被多处来源使用」的信号；Redis 异常时返回 0（fail-open）。
func (c *LoginRiskCache) RecordIP(ctx context.Context, tenantID int64, username, ip string) int {
	if c.rdb == nil || username == "" || ip == "" {
		return 0
	}
	key := fmt.Sprintf(riskIPSetKeyFmt, tenantID, username)
	if _, err := c.rdb.SAdd(ctx, key, ip).Result(); err != nil {
		c.log.Warnf("record login ip failed: %v", err)
		return 0
	}
	c.rdb.Expire(ctx, key, riskIPWindow)
	// 封顶：集合过大时裁掉最旧的（SRem 任意成员，够用即可）
	if n, err := c.rdb.SCard(ctx, key).Result(); err == nil && n > riskIPSetMax {
		if members, err := c.rdb.SRandMemberN(ctx, key, n-riskIPSetMax).Result(); err == nil && len(members) > 0 {
			c.rdb.SRem(ctx, key, toAnySlice(members)...)
		}
	}
	n, err := c.rdb.SCard(ctx, key).Result()
	if err != nil {
		return 0
	}
	return int(n)
}

func toAnySlice(ss []string) []interface{} {
	out := make([]interface{}, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

// DistinctIPCount 查询同账号短窗口内出现过的来源 IP 数。
func (c *LoginRiskCache) DistinctIPCount(ctx context.Context, tenantID int64, username string) int {
	if c.rdb == nil || username == "" {
		return 0
	}
	n, err := c.rdb.SCard(ctx, fmt.Sprintf(riskIPSetKeyFmt, tenantID, username)).Result()
	if err != nil {
		return 0
	}
	return int(n)
}

// LastLogin 读取最近一次成功登录的画像；不存在返回 nil。
func (c *LoginRiskCache) LastLogin(ctx context.Context, tenantID int64, username string) *LastLoginProfile {
	if c.rdb == nil || username == "" {
		return nil
	}
	raw, err := c.rdb.Get(ctx, fmt.Sprintf(riskLastLoginKeyFmt, tenantID, username)).Result()
	if err != nil {
		return nil
	}
	p := &LastLoginProfile{}
	// 极简解析：避免为多个字段引入 JSON 编解码依赖（值由本包写入，格式可控）
	ip, ua, fp, country, at := parseLastLogin(raw)
	if ip == "" && ua == "" {
		return nil
	}
	p.IP, p.UserAgent, p.DeviceFingerprint, p.Country = ip, ua, fp, country
	if at > 0 {
		p.At = time.Unix(at, 0)
	}
	return p
}

// RecordLogin 记录一次成功登录的画像（IP / UA / 设备指纹 / 国家）。
func (c *LoginRiskCache) RecordLogin(ctx context.Context, tenantID int64, username, ip, ua, fingerprint, country string) {
	if c.rdb == nil || username == "" {
		return
	}
	val := encodeLastLogin(ip, ua, fingerprint, country, time.Now().Unix())
	if err := c.rdb.Set(ctx, fmt.Sprintf(riskLastLoginKeyFmt, tenantID, username), val, riskLastLoginTTL).Err(); err != nil {
		c.log.Warnf("record login profile failed: %v", err)
	}
}

// Clear 清掉某账号的风控信号（账号删除 / 管理员重置时用）。
func (c *LoginRiskCache) Clear(ctx context.Context, tenantID int64, username string) {
	if c.rdb == nil || username == "" {
		return
	}
	c.rdb.Del(ctx,
		fmt.Sprintf(riskIPSetKeyFmt, tenantID, username),
		fmt.Sprintf(riskLastLoginKeyFmt, tenantID, username),
	)
}

// ── 极简编解码（ip|ua|fingerprint|unix|country 五段，用 \x1f 分隔避免 UA 里的
// 空格干扰；旧数据为三段（无指纹）/四段（无国家），解析按段数兼容） ──

const lastLoginSep = "\x1f"

func encodeLastLogin(ip, ua, fingerprint, country string, at int64) string {
	return ip + lastLoginSep + ua + lastLoginSep + fingerprint + lastLoginSep +
		strconv.FormatInt(at, 10) + lastLoginSep + country
}

func parseLastLogin(raw string) (ip, ua, fingerprint, country string, at int64) {
	// 手写切分，避免 strings.Split 在某段含分隔符时的歧义
	parts := splitN(raw, lastLoginSep, 5)
	if len(parts) >= 1 {
		ip = parts[0]
	}
	if len(parts) >= 2 {
		ua = parts[1]
	}
	if len(parts) >= 4 {
		// 四段（含指纹格式）：fp | at
		fingerprint = parts[2]
		at, _ = strconv.ParseInt(parts[3], 10, 64)
	} else if len(parts) >= 3 {
		// 三段（旧格式）：at
		at, _ = strconv.ParseInt(parts[2], 10, 64)
	}
	if len(parts) >= 5 {
		// 五段（含国家格式）：country
		country = parts[4]
	}
	return
}

func splitN(s, sep string, n int) []string {
	out := make([]string, 0, n)
	for len(out) < n-1 {
		i := indexOf(s, sep)
		if i < 0 {
			break
		}
		out = append(out, s[:i])
		s = s[i+len(sep):]
	}
	out = append(out, s)
	return out
}

func indexOf(s, sep string) int {
	for i := 0; i+len(sep) <= len(s); i++ {
		if s[i:i+len(sep)] == sep {
			return i
		}
	}
	return -1
}
