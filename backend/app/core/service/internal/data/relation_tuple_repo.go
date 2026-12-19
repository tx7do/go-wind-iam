package data

import (
	"context"
	"strconv"

	"entgo.io/ent/dialect/sql"
	"github.com/go-kratos/kratos/v2/log"
	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"
	entCrud "github.com/tx7do/go-crud/entgo"
	"github.com/tx7do/go-utils/copierutil"
	"github.com/tx7do/go-utils/mapper"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	"go-wind-iam/app/core/service/internal/data/ent"
	"go-wind-iam/app/core/service/internal/data/ent/predicate"
	"go-wind-iam/app/core/service/internal/data/ent/relationtuple"

	permissionV1 "go-wind-iam/api/gen/go/permission/service/v1"
)

// RelationTupleRepo 关系元组（ReBAC / Zanzibar 子集）数据访问。
type RelationTupleRepo struct {
	entClient *entCrud.EntClient[*ent.Client]
	log       *log.Helper

	mapper *mapper.CopierMapper[permissionV1.RelationTuple, ent.RelationTuple]

	repository *entCrud.Repository[
		ent.RelationTupleQuery, ent.RelationTupleSelect,
		ent.RelationTupleCreate, ent.RelationTupleCreateBulk,
		ent.RelationTupleUpdate, ent.RelationTupleUpdateOne,
		ent.RelationTupleDelete,
		predicate.RelationTuple,
		permissionV1.RelationTuple, ent.RelationTuple,
	]
}

func NewRelationTupleRepo(ctx *bootstrap.Context, entClient *entCrud.EntClient[*ent.Client]) *RelationTupleRepo {
	repo := &RelationTupleRepo{
		log:       ctx.NewLoggerHelper("relation-tuple/repo/core-service"),
		entClient: entClient,
		mapper:    mapper.NewCopierMapper[permissionV1.RelationTuple, ent.RelationTuple](),
	}

	repo.init()

	return repo
}

func (r *RelationTupleRepo) init() {
	r.repository = entCrud.NewRepository[
		ent.RelationTupleQuery, ent.RelationTupleSelect,
		ent.RelationTupleCreate, ent.RelationTupleCreateBulk,
		ent.RelationTupleUpdate, ent.RelationTupleUpdateOne,
		ent.RelationTupleDelete,
		predicate.RelationTuple,
		permissionV1.RelationTuple, ent.RelationTuple,
	](r.mapper)

	r.mapper.AppendConverters(copierutil.NewTimeStringConverterPair())
	r.mapper.AppendConverters(copierutil.NewTimeTimestamppbConverterPair())
}

func (r *RelationTupleRepo) Count(ctx context.Context, whereCond []func(s *sql.Selector)) (int, error) {
	builder := r.entClient.Client().RelationTuple.Query()
	if len(whereCond) != 0 {
		builder.Modify(whereCond...)
	}

	count, err := builder.Count(ctx)
	if err != nil {
		r.log.Errorf("query count failed: %s", err.Error())
		return 0, permissionV1.ErrorInternalServerError("query count failed")
	}

	return count, nil
}

func (r *RelationTupleRepo) List(ctx context.Context, req *paginationV1.PagingRequest) (*permissionV1.ListRelationTupleResponse, error) {
	if req == nil {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}

	builder := r.entClient.Client().RelationTuple.Query()

	ret, err := r.repository.ListWithPaging(ctx, builder, builder.Clone(), req)
	if err != nil {
		return nil, err
	}
	if ret == nil {
		return &permissionV1.ListRelationTupleResponse{Total: 0, Items: nil}, nil
	}

	return &permissionV1.ListRelationTupleResponse{
		Total: uint32(ret.Total),
		Items: ret.Items,
	}, nil
}

func (r *RelationTupleRepo) Get(ctx context.Context, req *permissionV1.GetRelationTupleRequest) (*permissionV1.RelationTuple, error) {
	if req == nil {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}

	builder := r.entClient.Client().RelationTuple.Query()

	var whereCond []func(s *sql.Selector)
	switch req.QueryBy.(type) {
	default:
	case *permissionV1.GetRelationTupleRequest_Id:
		whereCond = append(whereCond, relationtuple.IDEQ(req.GetId()))
	}

	var viewMask *fieldmaskpb.FieldMask
	if req.GetViewMask() != "" {
		viewMask = &fieldmaskpb.FieldMask{Paths: []string{req.GetViewMask()}}
	}
	return r.repository.Get(ctx, builder, viewMask, whereCond...)
}

// ListAllEnabled 列出全部启用的元组（授权引擎装载用）。
func (r *RelationTupleRepo) ListAllEnabled(ctx context.Context) ([]*permissionV1.RelationTuple, error) {
	rows, err := r.entClient.Client().RelationTuple.Query().
		Where(relationtuple.StatusEQ(relationtuple.StatusOn)).
		All(ctx)
	if err != nil {
		r.log.Errorf("list relation tuples failed: %s", err.Error())
		return nil, permissionV1.ErrorInternalServerError("list relation tuples failed")
	}

	items := make([]*permissionV1.RelationTuple, 0, len(rows))
	for _, row := range rows {
		if row == nil {
			continue
		}
		items = append(items, r.toProto(row))
	}
	return items, nil
}

// Check 对象级关系检查：user 是否对 object 拥有 relation。
//
// 支持 Zanzibar 子集语义：
//  1. 直接命中 `object#relation@user`
//  2. userset 组展开：`object#relation@group:eng#member` + `group:eng#member@user`
//  3. parent 继承：`object#parent@parentObj` → 递归查 parentObj 的同 relation
func (r *RelationTupleRepo) Check(ctx context.Context, object, relation, user string) (bool, error) {
	if object == "" || relation == "" || user == "" {
		return false, permissionV1.ErrorBadRequest("invalid parameter")
	}

	visited := make(map[string]struct{})
	return r.check(ctx, object, relation, user, visited)
}

func (r *RelationTupleRepo) check(ctx context.Context, object, relation, user string, visited map[string]struct{}) (bool, error) {
	key := object + "#" + relation + "@" + user
	if _, ok := visited[key]; ok {
		return false, nil
	}
	visited[key] = struct{}{}

	// 该对象 + 关系下的全部主体。
	users, err := r.entClient.Client().RelationTuple.Query().
		Where(
			relationtuple.ObjectEQ(object),
			relationtuple.RelationEQ(relation),
			relationtuple.StatusEQ(relationtuple.StatusOn),
		).
		All(ctx)
	if err != nil {
		r.log.Errorf("query relation tuples failed: %s", err.Error())
		return false, permissionV1.ErrorInternalServerError("query relation tuples failed")
	}

	for _, u := range users {
		subject := u.User
		if subject == user {
			return true, nil
		}
		// userset：`group:eng#member`
		if idx := indexHash(subject); idx > 0 {
			groupObj := subject[:idx]
			groupRel := subject[idx+1:]
			ok, err := r.check(ctx, groupObj, groupRel, user, visited)
			if err != nil {
				return false, err
			}
			if ok {
				return true, nil
			}
		}
	}

	// parent 继承：object#parent@parentObj → 查 parentObj 的同 relation。
	parents, err := r.entClient.Client().RelationTuple.Query().
		Where(
			relationtuple.ObjectEQ(object),
			relationtuple.RelationEQ("parent"),
			relationtuple.StatusEQ(relationtuple.StatusOn),
		).
		All(ctx)
	if err != nil {
		r.log.Errorf("query parent tuples failed: %s", err.Error())
		return false, permissionV1.ErrorInternalServerError("query parent tuples failed")
	}
	for _, p := range parents {
		if indexHash(p.User) > 0 {
			continue
		}
		ok, err := r.check(ctx, p.User, relation, user, visited)
		if err != nil {
			return false, err
		}
		if ok {
			return true, nil
		}
	}

	return false, nil
}

// BulkWrite 批量写入元组（导入;同租户内 object#relation@user 重复的跳过,幂等）。
// 返回 (written, skipped)。
func (r *RelationTupleRepo) BulkWrite(ctx context.Context, items []*permissionV1.RelationTuple) (int32, int32, error) {
	if len(items) == 0 {
		return 0, 0, nil
	}

	// 逐条查重（导入量级可控;逐条保证租户隔离与去重语义清晰）。
	var written, skipped int32
	bulk := make([]*ent.RelationTupleCreate, 0, len(items))
	for _, item := range items {
		if item.GetObject() == "" || item.GetRelation() == "" || item.GetUser() == "" {
			skipped++
			continue
		}
		exists, err := r.entClient.Client().RelationTuple.Query().
			Where(
				relationtuple.ObjectEQ(item.GetObject()),
				relationtuple.RelationEQ(item.GetRelation()),
				relationtuple.UserEQ(item.GetUser()),
			).
			Exist(ctx)
		if err != nil {
			r.log.Errorf("check tuple exists failed: %s", err.Error())
			return written, skipped, permissionV1.ErrorInternalServerError("bulk write failed")
		}
		if exists {
			skipped++
			continue
		}
		bulk = append(bulk, r.entClient.Client().RelationTuple.Create().
			SetNillableTenantID(item.TenantId).
			SetObject(item.GetObject()).
			SetRelation(item.GetRelation()).
			SetUser(item.GetUser()).
			SetStatus(relationtuple.StatusOn))
	}
	if len(bulk) > 0 {
		if _, err := r.entClient.Client().RelationTuple.CreateBulk(bulk...).Save(ctx); err != nil {
			r.log.Errorf("bulk write tuples failed: %s", err.Error())
			return written, skipped, permissionV1.ErrorInternalServerError("bulk write failed")
		}
		written += int32(len(bulk))
	}
	return written, skipped, nil
}

// ExportAll 列出全部启用的元组（导出用,不分页）。
func (r *RelationTupleRepo) ExportAll(ctx context.Context) ([]*permissionV1.RelationTuple, error) {
	return r.ListAllEnabled(ctx)
}

// ListUsersForObject 反向查询：谁对该对象拥有该关系。
//
// 展开：直接主体 + userset 组成员（递归,深度受限）+ parent 继承链上的同关系主体。
func (r *RelationTupleRepo) ListUsersForObject(ctx context.Context, object, relation string) ([]string, error) {
	if object == "" || relation == "" {
		return nil, permissionV1.ErrorBadRequest("invalid parameter")
	}

	users := make(map[string]struct{})
	visited := make(map[string]struct{})
	if err := r.collectUsers(ctx, object, relation, users, visited, 0); err != nil {
		return nil, err
	}

	out := make([]string, 0, len(users))
	for u := range users {
		out = append(out, u)
	}
	return out, nil
}

// maxUsersetDepth userset / parent 展开深度上限（防环 + 防爆）。
const maxUsersetDepth = 8

func (r *RelationTupleRepo) collectUsers(ctx context.Context, object, relation string, users map[string]struct{}, visited map[string]struct{}, depth int) error {
	if depth > maxUsersetDepth {
		return nil
	}
	key := object + "#" + relation
	if _, ok := visited[key]; ok {
		return nil
	}
	visited[key] = struct{}{}

	rows, err := r.entClient.Client().RelationTuple.Query().
		Where(
			relationtuple.ObjectEQ(object),
			relationtuple.RelationEQ(relation),
			relationtuple.StatusEQ(relationtuple.StatusOn),
		).
		All(ctx)
	if err != nil {
		r.log.Errorf("reverse query tuples failed: %s", err.Error())
		return permissionV1.ErrorInternalServerError("reverse query failed")
	}

	for _, row := range rows {
		subject := row.User
		// userset 形式（obj#rel）：展开该组的成员。
		if idx := indexHash(subject); idx > 0 {
			if err := r.collectUsers(ctx, subject[:idx], subject[idx+1:], users, visited, depth+1); err != nil {
				return err
			}
			continue
		}
		users[subject] = struct{}{}
	}

	// parent 继承：父对象上的同关系主体同样有权限。
	if relation == "parent" {
		return nil
	}
	parents, err := r.entClient.Client().RelationTuple.Query().
		Where(
			relationtuple.ObjectEQ(object),
			relationtuple.RelationEQ("parent"),
			relationtuple.StatusEQ(relationtuple.StatusOn),
		).
		All(ctx)
	if err != nil {
		r.log.Errorf("reverse query parents failed: %s", err.Error())
		return permissionV1.ErrorInternalServerError("reverse query failed")
	}
	for _, p := range parents {
		if indexHash(p.User) > 0 {
			continue
		}
		if err := r.collectUsers(ctx, p.User, relation, users, visited, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// indexHash 返回字符串中 `#` 的下标（无则 -1）。
func indexHash(s string) int {
	for i := 0; i < len(s); i++ {
		if s[i] == '#' {
			return i
		}
	}
	return -1
}

func (r *RelationTupleRepo) Create(ctx context.Context, req *permissionV1.CreateRelationTupleRequest) error {
	if req == nil || req.Data == nil {
		return permissionV1.ErrorBadRequest("invalid parameter")
	}
	if req.Data.GetObject() == "" || req.Data.GetRelation() == "" || req.Data.GetUser() == "" {
		return permissionV1.ErrorBadRequest("object, relation and user are required")
	}

	builder := r.entClient.Client().RelationTuple.
		Create().
		SetObject(req.Data.GetObject()).
		SetRelation(req.Data.GetRelation()).
		SetUser(req.Data.GetUser()).
		SetNillableTenantID(req.Data.TenantId)

	err := builder.Exec(ctx)
	if err != nil {
		r.log.Errorf("insert relation tuple failed: %s", err.Error())
		return permissionV1.ErrorInternalServerError("insert relation tuple failed")
	}

	return nil
}

func (r *RelationTupleRepo) Update(ctx context.Context, req *permissionV1.UpdateRelationTupleRequest) error {
	if req == nil || req.Data == nil {
		return permissionV1.ErrorBadRequest("invalid parameter")
	}

	builder := r.entClient.Client().RelationTuple.
		UpdateOneID(req.Data.GetId()).
		SetNillableObject(req.Data.Object).
		SetNillableRelation(req.Data.Relation).
		SetNillableUser(req.Data.User).
		SetNillableTenantID(req.Data.TenantId)

	err := builder.Exec(ctx)
	if err != nil {
		r.log.Errorf("update relation tuple failed: %s", err.Error())
		return permissionV1.ErrorInternalServerError("update relation tuple failed")
	}

	return nil
}

func (r *RelationTupleRepo) Delete(ctx context.Context, req *permissionV1.DeleteRelationTupleRequest) error {
	if req == nil {
		return permissionV1.ErrorBadRequest("invalid parameter")
	}

	err := r.entClient.Client().RelationTuple.
		DeleteOneID(req.GetId()).
		Exec(ctx)
	if err != nil {
		r.log.Errorf("delete relation tuple failed: %s", err.Error())
		return permissionV1.ErrorInternalServerError("delete relation tuple failed")
	}

	return nil
}

// toProto 把 ent 实体转成 proto。
func (r *RelationTupleRepo) toProto(row *ent.RelationTuple) *permissionV1.RelationTuple {
	out := &permissionV1.RelationTuple{}
	if row == nil {
		return out
	}
	out.Id = &row.ID
	out.Object = &row.Object
	out.Relation = &row.Relation
	out.User = &row.User
	out.TenantId = row.TenantID
	if row.CreatedBy != nil {
		v := strconv.FormatInt(*row.CreatedBy, 10)
		out.CreatedBy = &v
	}
	if row.UpdatedBy != nil {
		v := strconv.FormatInt(*row.UpdatedBy, 10)
		out.UpdatedBy = &v
	}
	if row.Status != nil {
		status := int32(0)
		if *row.Status == relationtuple.StatusOn {
			status = 1
		}
		out.Status = &status
	}
	if row.CreatedAt != nil {
		out.CreatedAt = timestamppb.New(*row.CreatedAt)
	}
	if row.UpdatedAt != nil {
		out.UpdatedAt = timestamppb.New(*row.UpdatedAt)
	}
	return out
}

// checkTuples 纯函数版的关系检查（供单测直接验证图遍历语义，不依赖数据库）。
//
// tuples 为全部关系元组快照；语义与 Check 完全一致：
//  1. 直接命中 `object#relation@user`
//  2. userset 组展开：`object#relation@group:eng#member` + `group:eng#member@user`
//  3. parent 继承：`object#parent@parentObj` → 递归查 parentObj 的同 relation
func checkTuples(tuples []*permissionV1.RelationTuple, object, relation, user string) bool {
	visited := make(map[string]struct{})
	return checkTuplesRec(tuples, object, relation, user, visited)
}

func checkTuplesRec(tuples []*permissionV1.RelationTuple, object, relation, user string, visited map[string]struct{}) bool {
	key := object + "#" + relation + "@" + user
	if _, ok := visited[key]; ok {
		return false
	}
	visited[key] = struct{}{}

	var subjects []string
	for _, t := range tuples {
		if t == nil || t.GetObject() != object || t.GetRelation() != relation {
			continue
		}
		subjects = append(subjects, t.GetUser())
	}
	for _, subject := range subjects {
		if subject == user {
			return true
		}
		if idx := indexHash(subject); idx > 0 {
			if checkTuplesRec(tuples, subject[:idx], subject[idx+1:], user, visited) {
				return true
			}
		}
	}

	for _, t := range tuples {
		if t == nil || t.GetObject() != object || t.GetRelation() != "parent" {
			continue
		}
		if indexHash(t.GetUser()) > 0 {
			continue
		}
		if checkTuplesRec(tuples, t.GetUser(), relation, user, visited) {
			return true
		}
	}
	return false
}
