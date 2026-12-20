package authorizer

import (
	"context"
	"fmt"

	"github.com/go-kratos/kratos/v2/log"

	authzEngine "github.com/tx7do/kratos-authz/engine"
	"github.com/tx7do/kratos-authz/engine/casbin"
	"github.com/tx7do/kratos-authz/engine/noop"
	"github.com/tx7do/kratos-authz/engine/opa"
)

// EngineConfig 引擎选择配置。
type EngineConfig struct {
	// Type 引擎类型："noop" | "casbin" | "opa" | "zanzibar"；空串按 noop 处理。
	Type string
}

// Authorizer 权限管理器：按配置选择授权引擎，从 Provider 拉取
// 角色→(path,method) 策略并按引擎格式装载。
type Authorizer struct {
	logger *log.Helper

	engine   authzEngine.Engine
	provider Provider

	// conds ABAC 条件索引（按 subject/resource/action 存条件表达式）。
	// 每次 ResetPolicies 重建，Engine() 返回的引擎经 NewABACAwareAuthorizer
	// 包装后按该索引做条件收窄。
	conds *ConditionIndex
}

// NewAuthorizer 创建权限管理器。
//
// cfg 为 nil 表示"未配置授权"，此时引擎保持 nil（与配置缺失语义一致，
// 调用方应在使用 Engine() 前自行判空）——不静默降级为放行的 noop。
func NewAuthorizer(
	ctx context.Context,
	logger log.Logger,
	cfg *EngineConfig,
	provider Provider,
) *Authorizer {
	if ctx == nil {
		ctx = context.Background()
	}
	if logger == nil {
		logger = log.DefaultLogger
	}

	a := &Authorizer{
		logger:   log.NewHelper(log.With(logger, "module", "authorizer")),
		provider: provider,
		conds:    NewConditionIndex(),
	}

	a.init(ctx, cfg)

	return a
}

func (a *Authorizer) init(ctx context.Context, cfg *EngineConfig) {
	if cfg == nil {
		a.logger.Warn("authorization config is nil")
		return
	}
	a.engine = a.newEngine(ctx, cfg)
}

// Engine 返回授权引擎（恒经 ABAC 条件收窄包装层,对 OPA/Casbin 两种引擎都生效）。
//
// 包装层内部动态取条件索引（condsFn 每次判定时读 a.conds），因此无论
// Engine() 在 ResetPolicies 之前还是之后被装配捕获，条件收窄都随策略
// 重载保持最新——不会出现「装配期条件为空 → 恒放行」的时序缺口。
// 条件为空时包装层直接透传内层引擎,无额外开销。
func (a *Authorizer) Engine() authzEngine.Engine {
	if a.engine == nil {
		return nil
	}
	condsFn := func() *ConditionIndex { return a.conds }
	return &abacEngine{Authorizer: NewABACAwareAuthorizer(a.engine, condsFn), writer: a.engine}
}

// abacEngine 让条件收窄包装层同时满足 authzEngine.Engine（Writer 透传内层）。
type abacEngine struct {
	authzEngine.Authorizer
	writer authzEngine.Writer
}

func (e *abacEngine) SetPolicies(ctx context.Context, policies authzEngine.PolicyMap, roles authzEngine.RoleMap) error {
	return e.writer.SetPolicies(ctx, policies, roles)
}

// ResetPolicies 重置策略
func (a *Authorizer) ResetPolicies(ctx context.Context) error {
	if a.engine == nil {
		return fmt.Errorf("authorization engine is not initialized")
	}

	result, err := a.provider.ProvidePolicies(ctx)
	if err != nil {
		a.logger.Errorf("provide authorizer data error: %v", err)
		return err
	}

	// 路径模板规范化：运行时 mux 模板用 proto 字段名（{user_id}），
	// OpenAPI→sys_apis 策略快照链用 json_name（{userId}），两种拼写并存
	// 会让逐字匹配恒不命中——装载前统一折算成 snake_case。
	// 关系元组不走 path 语义，跳过。
	for subject, apis := range result {
		if subject == ZanzibarTuplesKey {
			continue
		}
		for i := range apis {
			apis[i].Path = CanonicalizePathTemplate(apis[i].Path)
		}
	}

	// ABAC 条件索引：每次重载策略时随 Provider 结果重建（携带各策略的
	// cache_ttl,供包装层的结果缓存使用）。
	conds := NewConditionIndex()
	for subject, apis := range result {
		for _, api := range apis {
			if cond := api.Condition; cond != "" {
				conds.Add(subject, api.Path, api.Method, api.Domain, cond, api.CacheTTL)
			}
		}
	}
	a.conds = conds

	var policies authzEngine.PolicyMap

	switch a.engine.Name() {
	case "casbin":
		if policies, err = a.generateCasbinPolicies(result); err != nil {
			a.logger.Errorf("generate casbin policies error: %v", err)
			return err
		}

	case "opa":
		if policies, err = a.generateOpaPolicies(result); err != nil {
			a.logger.Errorf("generate OPA policies error: %v", err)
			return err
		}

	case "zanzibar":
		// 关系元组 + 角色路由映射均经 policies/roles 装载。
		tuples := a.generateZanzibarTuples(result)
		roles := a.generateZanzibarRoles(result)
		if err = a.engine.SetPolicies(ctx, authzEngine.PolicyMap{"tuples": tuples}, roles); err != nil {
			a.logger.Errorf("set zanzibar policies error: %v", err)
			return err
		}
		a.logger.Infof("reloaded zanzibar tuples [%d] successfully", len(tuples))
		return nil

	case "noop":
		return nil

	default:
		err = fmt.Errorf("unknown engine name: %s", a.engine.Name())
		a.logger.Warnf("%s", err.Error())
		return err
	}

	if err = a.engine.SetPolicies(ctx, policies, nil); err != nil {
		a.logger.Errorf("set policies error: %v", err)
		return err
	}

	a.logger.Infof("reloaded policy rules [%d] successfully for engine: %s", len(policies), a.engine.Name())

	return nil
}

// generateCasbinPolicies 生成 Casbin 策略
func (a *Authorizer) generateCasbinPolicies(data PermissionDataMap) (authzEngine.PolicyMap, error) {
	var rules []casbin.PolicyRule

	for roleCode, aRules := range data {
		for _, api := range aRules {
			rules = append(rules, casbin.PolicyRule{
				PType: "p",
				V0:    roleCode,
				V1:    api.Path,
				V2:    api.Method,
				V3:    api.Domain,
			})
		}
	}

	policies := authzEngine.PolicyMap{
		"policies": rules,
		"projects": authzEngine.MakeProjects(),
	}

	return policies, nil
}

// generateOpaPolicies 生成 OPA 策略
func (a *Authorizer) generateOpaPolicies(data PermissionDataMap) (authzEngine.PolicyMap, error) {
	type OpaPolicyPath struct {
		Pattern string `json:"pattern"`
		Method  string `json:"method"`
		// Condition ABAC 条件收窄表达式（空=无）。OPA 内置 rbac.rego 不在
		// rego 层重复实现条件 DSL——条件统一由 Go 包装层收窄（对 OPA/Casbin
		// 一致）;该字段仅供策略数据内省与自定义 rego 参考使用。
		Condition string `json:"condition,omitempty"`
	}

	policies := make(authzEngine.PolicyMap, len(data))

	for roleCode, aRule := range data {
		paths := make([]OpaPolicyPath, 0, len(aRule))

		for _, api := range aRule {
			paths = append(paths, OpaPolicyPath{
				Pattern:   api.Path,
				Method:    api.Method,
				Condition: api.Condition,
			})
		}

		policies[roleCode] = paths
	}

	return policies, nil
}

// newEngine 创建权限引擎
func (a *Authorizer) newEngine(ctx context.Context, cfg *EngineConfig) authzEngine.Engine {
	switch cfg.Type {
	case "casbin":
		return a.newEngineCasbin(ctx)

	case "opa":
		return a.newEngineOPA(ctx)

	case "zanzibar":
		return a.newEngineZanzibar(ctx)

	default:
		fallthrough
	case "", "noop":
		return a.newEngineNoop(ctx)
	}
}

// newEngineZanzibar 创建 Zanzibar（ReBAC）引擎。
func (a *Authorizer) newEngineZanzibar(_ context.Context) authzEngine.Engine {
	return NewZanzibarEngine()
}

// newEngineNoop 创建 Noop 引擎
func (a *Authorizer) newEngineNoop(ctx context.Context) authzEngine.Engine {
	state, err := noop.NewEngine(ctx)
	if err != nil {
		a.logger.Errorf("new noop engine error: %v", err)
		return nil
	}
	return state
}

// newEngineCasbin 创建 Casbin 引擎
func (a *Authorizer) newEngineCasbin(ctx context.Context) authzEngine.Engine {
	state, err := casbin.NewEngine(ctx)
	if err != nil {
		a.logger.Errorf("init casbin engine error: %v", err)
		return nil
	}
	return state
}

// newEngineOPA 创建 OPA 引擎
func (a *Authorizer) newEngineOPA(ctx context.Context) authzEngine.Engine {
	modelName := "rbac.rego"
	models := a.provider.ProvideModels("opa")
	var model []byte
	var ok bool
	if model, ok = models[modelName]; ok {
		a.logger.Infof("load custom OPA model: %s", modelName)
	} else {
		a.logger.Errorf("OPA model not found: %s", modelName)
		return nil
	}

	state, err := opa.NewEngine(ctx,
		opa.WithModulesFromString(map[string]string{
			modelName: string(model),
		}),
	)
	if err != nil {
		a.logger.Errorf("init opa engine error: %v", err)
		return nil
	}

	// 模型有效性探测：上游 WithModulesFromString 对无法解析的自定义模型吞错，
	// NewEngine 随即回退编译内置资产策略并正常返回引擎。此处显式再走一次解析：
	// 出错即证明引擎当前跑的是内置资产策略而非运营者部署的模型——该分支
	// 只记日志仍返回引擎会带错误语义静默上线，改为返回 denyAllEngine
	// 全量拒绝（fail-closed），并高声报错提示运营者修复模型。
	if err = state.InitModulesFromString(map[string]string{
		modelName: string(model),
	}); err != nil {
		a.logger.Errorf(
			"custom OPA model [%s] failed to parse, engine rejected (all requests will be denied until fixed): %v",
			modelName, err)
		return denyAllEngine{}
	}

	return state
}
