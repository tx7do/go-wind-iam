# gowind-iam Helm Chart

GoWind IAM 的 Kubernetes 交付件：`core`（协议端点 :7790，探针 /healthz /readyz）
与 `admin`（控制台 BFF :5600）双 Deployment，PostgreSQL / Redis 一律走外部实例。

## 安装

```bash
helm install gowind-iam ./deploy/helm/gowind-iam \
  --set database.host=postgres.data.svc.cluster.local \
  --set database.password='***' \
  --set redis.addr=redis.data.svc.cluster.local:6379 \
  --set protocol.issuer=https://auth.example.com \
  --set ingress.enabled=true \
  --set ingress.coreHost=auth.example.com \
  --set ingress.adminHost=iam-admin.example.com
```

## 生产清单

- `protocol.signingKeyFile`：签名私钥必须换掉内置开发密钥——把 PEM 放进 Secret
  挂载到容器后用该配置指向（也可经 ConfigMap 覆盖 `authenticator.yaml`）。
- `IAM_COOKIE_SECURE=true`（core.extraEnv）：HTTPS 部署必须。
- 多副本：core 无状态（会话在 Redis），可直接扩；admin 建议单副本或少量副本
  （OPA 策略快照进程内）。
- 建库：Ent 自动迁移在 core 首启建表；空库首启播种默认管理员（生产立即改密）。

## 升级 / 回滚

```bash
helm upgrade gowind-iam ./deploy/helm/gowind-iam -f my-values.yaml
helm rollback gowind-iam
```
