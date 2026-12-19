package data

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tx7do/go-utils/trans"

	identityV1 "go-wind-iam/api/gen/go/identity/service/v1"
)

func testDynamicUser() *identityV1.User {
	return &identityV1.User{
		Id:          trans.Ptr[int64](1001),
		TenantId:    trans.Ptr[int64](1),
		Username:    trans.Ptr("alice"),
		Nickname:    trans.Ptr("Ali"),
		Realname:    trans.Ptr("Alice Zhang"),
		Email:       trans.Ptr("alice@example.com"),
		Mobile:      trans.Ptr("13800000000"),
		Status:      trans.Ptr(identityV1.User_NORMAL),
		Gender:      trans.Ptr(identityV1.User_FEMALE),
		OrgUnitIds:  []int64{10, 20},
		PositionIds: []int64{30},
		RoleIds:     []int64{40},
	}
}

func TestParseDynamicGroupRule(t *testing.T) {
	t.Run("空规则", func(t *testing.T) {
		_, err := ParseDynamicGroupRule("   ")
		require.Error(t, err)
	})

	t.Run("非法 JSON", func(t *testing.T) {
		_, err := ParseDynamicGroupRule("{oops")
		require.Error(t, err)
	})

	t.Run("无条件", func(t *testing.T) {
		_, err := ParseDynamicGroupRule(`{"match":"all","conditions":[]}`)
		require.Error(t, err)
	})

	t.Run("不支持的字段", func(t *testing.T) {
		_, err := ParseDynamicGroupRule(`{"match":"all","conditions":[{"field":"salary","op":"eq","value":1}]}`)
		require.Error(t, err)
	})

	t.Run("不支持的运算符", func(t *testing.T) {
		_, err := ParseDynamicGroupRule(`{"match":"all","conditions":[{"field":"email","op":"like","value":"x"}]}`)
		require.Error(t, err)
	})

	t.Run("match 缺省为 all", func(t *testing.T) {
		rule, err := ParseDynamicGroupRule(`{"conditions":[{"field":"email","op":"ends_with","value":"@example.com"}]}`)
		require.NoError(t, err)
		assert.Equal(t, "all", rule.MatchMode)
	})

	t.Run("match 非法", func(t *testing.T) {
		_, err := ParseDynamicGroupRule(`{"match":"xor","conditions":[{"field":"email","op":"eq","value":"a"}]}`)
		require.Error(t, err)
	})
}

func TestDynamicGroupRule_Matches(t *testing.T) {
	user := testDynamicUser()

	t.Run("all 语义：全部满足才命中", func(t *testing.T) {
		rule, err := ParseDynamicGroupRule(`{"match":"all","conditions":[
			{"field":"email","op":"ends_with","value":"@example.com"},
			{"field":"status","op":"eq","value":"NORMAL"}
		]}`)
		require.NoError(t, err)
		assert.True(t, rule.Matches(user))

		rule2, err := ParseDynamicGroupRule(`{"match":"all","conditions":[
			{"field":"email","op":"ends_with","value":"@example.com"},
			{"field":"status","op":"eq","value":"DISABLED"}
		]}`)
		require.NoError(t, err)
		assert.False(t, rule2.Matches(user))
	})

	t.Run("any 语义：任一满足即命中", func(t *testing.T) {
		rule, err := ParseDynamicGroupRule(`{"match":"any","conditions":[
			{"field":"email","op":"ends_with","value":"@other.com"},
			{"field":"username","op":"eq","value":"alice"}
		]}`)
		require.NoError(t, err)
		assert.True(t, rule.Matches(user))
	})

	t.Run("org_unit_id 别名 + in", func(t *testing.T) {
		rule, err := ParseDynamicGroupRule(`{"match":"all","conditions":[
			{"field":"org_unit_id","op":"in","value":[20,30]}
		]}`)
		require.NoError(t, err)
		assert.True(t, rule.Matches(user))
	})

	t.Run("not_in", func(t *testing.T) {
		rule, err := ParseDynamicGroupRule(`{"match":"all","conditions":[
			{"field":"role_ids","op":"not_in","value":[99]}
		]}`)
		require.NoError(t, err)
		assert.True(t, rule.Matches(user))

		rule2, err := ParseDynamicGroupRule(`{"match":"all","conditions":[
			{"field":"role_ids","op":"not_in","value":[40]}
		]}`)
		require.NoError(t, err)
		assert.False(t, rule2.Matches(user))
	})

	t.Run("contains / starts_with", func(t *testing.T) {
		rule, err := ParseDynamicGroupRule(`{"match":"all","conditions":[
			{"field":"realname","op":"contains","value":"Zhang"},
			{"field":"email","op":"starts_with","value":"alice"}
		]}`)
		require.NoError(t, err)
		assert.True(t, rule.Matches(user))
	})

	t.Run("exists", func(t *testing.T) {
		rule, err := ParseDynamicGroupRule(`{"match":"all","conditions":[
			{"field":"mobile","op":"exists","value":true}
		]}`)
		require.NoError(t, err)
		assert.True(t, rule.Matches(user))

		rule2, err := ParseDynamicGroupRule(`{"match":"all","conditions":[
			{"field":"telephone","op":"exists","value":true}
		]}`)
		require.NoError(t, err)
		assert.False(t, rule2.Matches(user))
	})

	t.Run("数值比较", func(t *testing.T) {
		rule, err := ParseDynamicGroupRule(`{"match":"all","conditions":[
			{"field":"id","op":"gte","value":1000}
		]}`)
		require.NoError(t, err)
		assert.True(t, rule.Matches(user))

		rule2, err := ParseDynamicGroupRule(`{"match":"all","conditions":[
			{"field":"id","op":"lt","value":1000}
		]}`)
		require.NoError(t, err)
		assert.False(t, rule2.Matches(user))
	})

	t.Run("regex", func(t *testing.T) {
		rule, err := ParseDynamicGroupRule(`{"match":"all","conditions":[
			{"field":"email","op":"regex","value":"^alice@.*\\.com$"}
		]}`)
		require.NoError(t, err)
		assert.True(t, rule.Matches(user))
	})

	t.Run("nil 用户不命中", func(t *testing.T) {
		rule, err := ParseDynamicGroupRule(`{"match":"all","conditions":[{"field":"email","op":"eq","value":"a"}]}`)
		require.NoError(t, err)
		assert.False(t, rule.Matches(nil))
	})
}

func TestDynamicGroupRule_NeOnMissingField(t *testing.T) {
	// 字段缺失时 ne 视为不相等（命中）
	user := &identityV1.User{Id: trans.Ptr[int64](2)}
	rule, err := ParseDynamicGroupRule(`{"match":"all","conditions":[
		{"field":"telephone","op":"ne","value":"123"}
	]}`)
	require.NoError(t, err)
	assert.True(t, rule.Matches(user))
}

// TestRule_InGroup_Nested 嵌套组条件（P20 动态组嵌套）:
// 用户所在组编码经 resolver 注入,eq/in 命中、not_in 反向、无 resolver 不命中。
func TestRule_InGroup_Nested(t *testing.T) {
	user := &identityV1.User{Id: trans.Ptr(int64(42)), TenantId: trans.Ptr(int64(1))}
	resolver := GroupMembershipResolver(func(userID, tenantID int64) []string {
		if userID == 42 {
			return []string{"eng", "ops"}
		}
		return nil
	})

	// eq 命中
	rule, err := ParseDynamicGroupRule(`{"match":"all","conditions":[{"field":"in_group","op":"eq","value":"eng"}]}`)
	require.NoError(t, err)
	require.True(t, rule.MatchesWithResolver(user, resolver))
	// eq 不命中
	require.False(t, rule.MatchesWithResolver(user, GroupMembershipResolver(func(int64, int64) []string { return []string{"hr"} })))

	// in 数组
	rule, err = ParseDynamicGroupRule(`{"match":"all","conditions":[{"field":"in_groups","op":"in","value":["eng","fin"]}]}`)
	require.NoError(t, err)
	require.True(t, rule.MatchesWithResolver(user, resolver))

	// not_in
	rule, err = ParseDynamicGroupRule(`{"match":"all","conditions":[{"field":"in_group","op":"not_in","value":"hr"}]}`)
	require.NoError(t, err)
	require.True(t, rule.MatchesWithResolver(user, resolver))
	require.False(t, rule.MatchesWithResolver(user, GroupMembershipResolver(func(int64, int64) []string { return []string{"hr"} })))

	// 无 resolver:按字段缺失不命中
	rule, _ = ParseDynamicGroupRule(`{"match":"all","conditions":[{"field":"in_group","op":"eq","value":"eng"}]}`)
	require.False(t, rule.MatchesWithResolver(user, nil))

	// 与属性条件组合（and）
	rule, err = ParseDynamicGroupRule(`{"match":"all","conditions":[{"field":"in_group","op":"eq","value":"eng"},{"field":"email","op":"ends_with","value":"@example.com"}]}`)
	require.NoError(t, err)
	emailUser := &identityV1.User{
		Id:       trans.Ptr(int64(42)),
		TenantId: trans.Ptr(int64(1)),
		Email:    trans.Ptr("a@example.com"),
	}
	require.True(t, rule.MatchesWithResolver(emailUser, resolver))
	emailUser.Email = trans.Ptr("a@other.com")
	require.False(t, rule.MatchesWithResolver(emailUser, resolver))
}
