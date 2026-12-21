package service

import (
	"context"
	"strconv"

	"github.com/go-kratos/kratos/v2/log"
	paginationV1 "github.com/tx7do/go-crud/api/gen/go/pagination/v1"
	"github.com/tx7do/go-utils/trans"
	"github.com/tx7do/kratos-bootstrap/bootstrap"
	"google.golang.org/protobuf/types/known/emptypb"

	"go-wind-iam/app/core/service/internal/data"

	resourceV1 "go-wind-iam/api/gen/go/resource/service/v1"

	"go-wind-iam/pkg/constants"
	appViewer "go-wind-iam/pkg/entgo/viewer"
)

type MenuService struct {
	resourceV1.UnimplementedMenuServiceServer

	log *log.Helper

	menuRepo *data.MenuRepo
}

func NewMenuService(ctx *bootstrap.Context, menuRepo *data.MenuRepo) *MenuService {
	svc := &MenuService{
		log:      ctx.NewLoggerHelper("menu/service/core-service"),
		menuRepo: menuRepo,
	}

	svc.init()

	return svc
}

func (s *MenuService) init() {
	ctx := appViewer.NewSystemViewerContext(context.Background())
	if count, _ := s.menuRepo.Count(ctx, nil); count == 0 {
		_ = s.createDefaultMenus(ctx)
		return
	}
	// 已有库（旧版本播种过菜单）：补齐新增的默认菜单（按 ID / 路径幂等，不碰已有菜单）。
	s.syncDefaultMenus(ctx)
}

// syncDefaultMenus 增量补齐 DefaultMenus 中尚未入库的菜单。
// 仅补缺失项：已存在的菜单（同 ID 或同父同路径）保持原样，不会覆盖管理员的修改。
func (s *MenuService) syncDefaultMenus(ctx context.Context) {
	resp, err := s.menuRepo.List(ctx, &paginationV1.PagingRequest{NoPaging: trans.Ptr(true)}, false)
	if err != nil || resp == nil {
		return
	}
	existing := resp.GetItems()
	idSet := make(map[int64]bool, len(existing))
	// 判重键与库内唯一索引 (parent_id, path) 对齐：收件箱/个人中心等子路由
	// 与父目录同路径，全局 path 判重会误判为已存在而漏种。
	pathSet := make(map[string]bool, len(existing))
	for _, m := range existing {
		idSet[m.GetId()] = true
		pathSet[menuPathKey(m.GetParentId(), m.GetPath())] = true
	}
	for _, m := range constants.DefaultMenus {
		if idSet[m.GetId()] {
			continue
		}
		if pathSet[menuPathKey(m.GetParentId(), m.GetPath())] {
			continue
		}
		if err := s.menuRepo.Create(ctx, &resourceV1.CreateMenuRequest{Data: m}); err != nil {
			s.log.Errorf("sync default menu [%s] err: %v", m.GetName(), err)
			continue
		}
		idSet[m.GetId()] = true
		pathSet[menuPathKey(m.GetParentId(), m.GetPath())] = true
	}
}

// menuPathKey 构造 (parent_id, path) 复合判重键；根菜单 parent_id 记 0。
func menuPathKey(parentID int64, path string) string {
	if parentID < 0 {
		parentID = 0
	}
	return strconv.FormatInt(parentID, 10) + "|" + path
}

func (s *MenuService) List(ctx context.Context, req *paginationV1.PagingRequest) (*resourceV1.ListMenuResponse, error) {
	ret, err := s.menuRepo.List(ctx, req, false)
	if err != nil {

		return nil, err
	}

	return ret, nil
}

func (s *MenuService) Count(ctx context.Context, req *paginationV1.PagingRequest) (*resourceV1.CountMenuResponse, error) {
	return s.menuRepo.CountWithPaging(ctx, req)
}

func (s *MenuService) Get(ctx context.Context, req *resourceV1.GetMenuRequest) (*resourceV1.Menu, error) {
	ret, err := s.menuRepo.Get(ctx, req)
	if err != nil {

		return nil, err
	}

	return ret, nil
}

func (s *MenuService) Create(ctx context.Context, req *resourceV1.CreateMenuRequest) (*emptypb.Empty, error) {
	if req.Data == nil {
		return nil, resourceV1.ErrorBadRequest("invalid parameter")
	}

	if err := s.menuRepo.Create(ctx, req); err != nil {
		return nil, err
	}

	return &emptypb.Empty{}, nil
}

func (s *MenuService) Update(ctx context.Context, req *resourceV1.UpdateMenuRequest) (*emptypb.Empty, error) {
	if req.Data == nil {
		return nil, resourceV1.ErrorBadRequest("invalid parameter")
	}

	if err := s.menuRepo.Update(ctx, req); err != nil {
		return nil, err
	}

	return &emptypb.Empty{}, nil
}

func (s *MenuService) Delete(ctx context.Context, req *resourceV1.DeleteMenuRequest) (*emptypb.Empty, error) {
	if err := s.menuRepo.Delete(ctx, req); err != nil {
		return nil, err
	}
	return &emptypb.Empty{}, nil
}

func (s *MenuService) createDefaultMenus(ctx context.Context) error {
	for _, m := range constants.DefaultMenus {
		if err := s.menuRepo.Create(ctx, &resourceV1.CreateMenuRequest{Data: m}); err != nil {
			s.log.Errorf("create default menu err: %v", err)
			return err
		}
	}
	return nil
}
