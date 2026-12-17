export * from '#/transport/rest';
export { apiClient } from './client';
// 生成类型(Session 等)经上一行 `export *` 透出,composable 不再重复导出
export * from './composables';

// 由 protoc-gen-typescript-http 自动生成
export * from '#/generated/api/admin/service/v1';
