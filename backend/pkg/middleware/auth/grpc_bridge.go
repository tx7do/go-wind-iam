package auth

import (
	"context"

	"github.com/go-kratos/kratos/v2/middleware"

	authenticationV1 "go-wind-iam/api/gen/go/authentication/service/v1"

	"github.com/tx7do/go-utils/trans"
	"go-wind-iam/pkg/metadata"
)

// MetadataClaimsInjector 把 metadata.Server 恢复出的 operator 元数据重建为
// auth claims（auth.NewContext），使 core 侧 auth.FromContext 与单体形态一致。
// 注意：OperatorMetadata 仅携带 id/租户/角色 ID，不含角色码与用户名
// （控制台展示类 claims 由 BFF 层提供）；必须挂在 kratos metadata.Server 之后。
func MetadataClaimsInjector() middleware.Middleware {
	return func(handler middleware.Handler) middleware.Handler {
		return func(ctx context.Context, req interface{}) (interface{}, error) {
			// FromContext 返回 (claims, error)；无 claims 才走重建
			if _, claimErr := FromContext(ctx); claimErr != nil {
				if op, opErr := metadata.FromServerContext(ctx); opErr == nil && op != nil && op.GetUserId() > 0 {
					ctx = NewContext(ctx, &authenticationV1.UserTokenPayload{
						UserId:   op.GetUserId(),
						TenantId: trans.Ptr(op.GetTenantId()),
						// Username/Roles 不在 OperatorMetadata 契约内，留空；
						// 需要它们的 RPC 应显式查询或扩展元数据契约。
					})
				}
			}
			return handler(ctx, req)
		}
	}
}
