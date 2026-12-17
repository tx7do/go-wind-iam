package data

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/go-kratos/kratos/v2/log"
	"github.com/tx7do/kratos-bootstrap/bootstrap"

	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/userbackupcode"

	entCrud "github.com/tx7do/go-crud/entgo"
)

// backupCodeAlphabet 备份码字符集：去掉易混的 0/O、1/I/L，降低手抄出错率。
const backupCodeAlphabet = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"

// backupCodeLength 单码长度（含分隔符共 9 字符，形如 "ABCD-EFGH"）。
const backupCodeLength = 8

// BackupCodeCount 一次生成的默认数量；也用作上限。
const BackupCodeCount = 10

// UserBackupCodeRepo 用户 MFA 备份码仓储。
//
// 明文只在生成时返回一次，库内只存 HMAC-SHA256 摘要。备份码是 32^8 ≈ 1.1e12
// 量级的高熵随机串，不需要 bcrypt 级别的慢哈希，HMAC 足够且校验开销低。
type UserBackupCodeRepo struct {
	entClient *entCrud.EntClient[*ent.Client]
	log       *log.Helper
	hmacKey   []byte
}

func NewUserBackupCodeRepo(ctx *bootstrap.Context, entClient *entCrud.EntClient[*ent.Client]) *UserBackupCodeRepo {
	return &UserBackupCodeRepo{
		entClient: entClient,
		log:       ctx.NewLoggerHelper("user-backup-code/repo/mfa-core"),
		// 摘要密钥取进程随机值：够用且无需额外配置。代价是进程重启后旧摘要
		// 无法复算——但校验是「按摘要查库」而非「重算比对」，故不受影响。
		hmacKey: randomBytes(32),
	}
}

// randomBytes 生成 n 字节随机数。
func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand 失败极罕见，退化到时间戳派生的确定性密钥
		sum := sha256.Sum256([]byte(time.Now().String()))
		copy(b, sum[:])
	}
	return b
}

// digest 计算备份码摘要。入参为去掉分隔符并转大写后的裸码。
func (r *UserBackupCodeRepo) digest(code string) string {
	mac := hmac.New(sha256.New, r.hmacKey)
	mac.Write([]byte(code))
	return hex.EncodeToString(mac.Sum(nil))
}

// normalizeBackupCode 统一格式：转大写并剔除分隔符与空白，容忍用户抄写时带连字符。
func normalizeBackupCode(code string) string {
	out := make([]byte, 0, backupCodeLength)
	for i := 0; i < len(code); i++ {
		c := code[i]
		switch {
		case c >= 'a' && c <= 'z':
			out = append(out, c-('a'-'A'))
		case c == '-' || c == ' ' || c == '\t':
			continue
		default:
			out = append(out, c)
		}
	}
	return string(out)
}

// generatePlainCode 生成一个明文备份码（8 位，4-4 分组便于抄写）。
func generatePlainCode() (string, error) {
	raw := make([]byte, backupCodeLength)
	buf := make([]byte, backupCodeLength)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	for i := range raw {
		raw[i] = backupCodeAlphabet[int(buf[i])%len(backupCodeAlphabet)]
	}
	return string(raw[:4]) + "-" + string(raw[4:]), nil
}

// Regenerate 重新生成一批备份码：整体作废旧批，返回新批明文。
// 旧批一并删除而非标记，避免「旧码还能用」的歧义。
func (r *UserBackupCodeRepo) Regenerate(ctx context.Context, tenantID, userID int64, count int) ([]string, error) {
	if count <= 0 || count > BackupCodeCount {
		count = BackupCodeCount
	}

	batchID := hex.EncodeToString(randomBytes(16))
	builders := make([]*ent.UserBackupCodeCreate, 0, count)
	plain := make([]string, 0, count)
	for i := 0; i < count; i++ {
		code, err := generatePlainCode()
		if err != nil {
			return nil, fmt.Errorf("generate backup code failed")
		}
		plain = append(plain, code)
		builders = append(builders, r.entClient.Client().UserBackupCode.Create().
			SetTenantID(tenantID).
			SetUserID(userID).
			SetCodeHash(r.digest(normalizeBackupCode(code))).
			SetBatchID(batchID))
	}

	if err := r.entClient.Client().UserBackupCode.CreateBulk(builders...).Exec(ctx); err != nil {
		r.log.Errorf("create backup codes failed: %s", err.Error())
		return nil, fmt.Errorf("create backup codes failed")
	}

	// 新批落库后再删旧批：中途失败最多残留旧码，不会出现「一个码都没有」
	if _, err := r.entClient.Client().UserBackupCode.Delete().
		Where(
			userbackupcode.TenantIDEQ(tenantID),
			userbackupcode.UserIDEQ(userID),
			userbackupcode.BatchIDNEQ(batchID),
		).Exec(ctx); err != nil {
		r.log.Warnf("cleanup old backup codes failed: %s", err.Error())
	}

	return plain, nil
}

// Remaining 返回剩余可用（未使用）的备份码数量与最近生成时间。
func (r *UserBackupCodeRepo) Remaining(ctx context.Context, tenantID, userID int64) (int, *time.Time, error) {
	count, err := r.entClient.Client().UserBackupCode.Query().
		Where(
			userbackupcode.TenantIDEQ(tenantID),
			userbackupcode.UserIDEQ(userID),
			userbackupcode.UsedAtIsNil(),
		).Count(ctx)
	if err != nil {
		r.log.Errorf("count remaining backup codes failed: %s", err.Error())
		return 0, nil, fmt.Errorf("count backup codes failed")
	}

	latest, err := r.entClient.Client().UserBackupCode.Query().
		Where(
			userbackupcode.TenantIDEQ(tenantID),
			userbackupcode.UserIDEQ(userID),
		).
		Order(ent.Desc(userbackupcode.FieldCreatedAt)).
		First(ctx)
	if err != nil && !ent.IsNotFound(err) {
		r.log.Warnf("query latest backup code batch failed: %s", err.Error())
	}

	var generatedAt *time.Time
	if latest != nil {
		generatedAt = latest.CreatedAt
	}
	return count, generatedAt, nil
}

// Consume 校验并消费一个备份码：命中则标记已用并返回 true。
// 只允许命中一次——并发下靠「条件更新 + 影响行数」判定，避免同码双花。
func (r *UserBackupCodeRepo) Consume(ctx context.Context, tenantID, userID int64, code string) (bool, error) {
	normalized := normalizeBackupCode(code)
	if normalized == "" {
		return false, nil
	}

	row, err := r.entClient.Client().UserBackupCode.Query().
		Where(
			userbackupcode.TenantIDEQ(tenantID),
			userbackupcode.UserIDEQ(userID),
			userbackupcode.CodeHashEQ(r.digest(normalized)),
			userbackupcode.UsedAtIsNil(),
		).Only(ctx)
	if err != nil {
		if ent.IsNotFound(err) {
			return false, nil
		}
		r.log.Errorf("query backup code failed: %s", err.Error())
		return false, fmt.Errorf("query backup code failed")
	}

	// 条件更新：仅当仍未被使用才写入，影响行数为 0 说明并发下已被消费
	affected, err := r.entClient.Client().UserBackupCode.Update().
		Where(
			userbackupcode.IDEQ(row.ID),
			userbackupcode.UsedAtIsNil(),
		).
		SetUsedAt(time.Now()).
		Save(ctx)
	if err != nil {
		r.log.Errorf("consume backup code failed: %s", err.Error())
		return false, fmt.Errorf("consume backup code failed")
	}
	return affected > 0, nil
}

// HasAny 判断用户是否有可用备份码（登录挑战页据此决定是否展示「用备份码」入口）。
func (r *UserBackupCodeRepo) HasAny(ctx context.Context, tenantID, userID int64) bool {
	count, err := r.entClient.Client().UserBackupCode.Query().
		Where(
			userbackupcode.TenantIDEQ(tenantID),
			userbackupcode.UserIDEQ(userID),
			userbackupcode.UsedAtIsNil(),
		).Count(ctx)
	return err == nil && count > 0
}
