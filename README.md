# kexcore-saml

KexCore 的 SAML 2.0 SDK，**只实现入站（Service Provider）方向**：把用户送到租户的 IdP 登录，消费返回的 Assertion，并把解析出的身份交给宿主应用。

出站的 Identity Provider 角色本版本不实现，接口预留在 [`pkg/idp`](./pkg/idp)，后续补齐不会改动 SP 的 API。

## 安装

```bash
go get github.com/roidmc/kexcore-saml@v0.1.0
```

当前处于 `0.x`，API 仍可能变动；`0.x` 内的破坏性变更只升次版本号。模块路径没有 `/vN` 后缀，升到 `v2` 之前无需改 import 路径。

## 快速开始

```go
package main

import (
	"net/http"

	"github.com/roidmc/kexcore-saml/pkg/sp"
)

func newEngine(idpMetadata []byte) (*sp.ServiceProvider, error) {
	return sp.New(sp.Config{
		// SP 自身的 entityID，建议按（租户, IdP）逐个生成
		EntityID: "https://id.example.com/saml/sp/acme/okta",
		// Assertion Consumer Service 的绝对地址
		ACSURL: "https://id.example.com/saml/acs/acme/okta",
		IdP: sp.IdPConfig{
			MetadataXML: idpMetadata,
		},
	})
}

// 发起登录：把用户重定向到返回的 URL，并保存 requestID 供回调时校验
func login(w http.ResponseWriter, r *http.Request, engine *sp.ServiceProvider) {
	redirectURL, requestID, err := engine.AuthnRequest(r.URL.Query().Get("relay_state"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	// requestID 应保存在该用户的会话里
	_ = requestID
	http.Redirect(w, r, redirectURL, http.StatusFound)
}

// 处理 IdP 回调：possibleRequestIDs 必须来自本次会话发起过的请求
func acs(w http.ResponseWriter, r *http.Request, engine *sp.ServiceProvider, possibleRequestIDs []string) {
	identity, err := engine.ParseResponse(r, possibleRequestIDs)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	_ = identity.NameID
	_ = identity.Email()
	_ = identity.Values("groups")
}
```

SP 元数据（给 IdP 配置用）：

```go
metadata, err := engine.Metadata()
```

IdP 元数据也可以直接拉取，默认只允许 HTTPS、限制 1 MiB：

```go
raw, err := sp.FetchMetadata(ctx, "https://idp.example.com/metadata", sp.FetchOptions{})
```

## 包结构

| 包 | 职责 |
|---|---|
| `pkg/sp` | SP 引擎：AuthnRequest、ACS 响应解析、元数据生成、重放防护 |
| `pkg/protocol` | 协议常量与类型，`Identity` 是唯一跨边界的结果类型 |
| `pkg/xmlsig` | 解析前的 XML 加固（DTD、实体、重复属性、命名空间改写等） |
| `pkg/idp` | 预留的出站 IdP 接口，当前所有入口返回 `ErrNotImplemented` |

本模块只负责 SAML 线上格式与其安全校验，**不导入宿主应用**；租户、用户存储、会话签发、HTTP 路由都由宿主负责。

## 安全默认值

这些都是刻意选择的默认值，改动前请确认风险：

- **`AllowIDPInitiated` 默认关闭**：IdP 主动发起的响应没有 `InResponseTo`，无法与你发起的登录对应起来，默认拒绝。
- **`AllowSHA1` 默认关闭**：仅当对接的旧 IdP 无法支持更强算法时才打开。
- **`ReplayCache` 必须由所有实例共享**：为 `nil` 时使用进程内存缓存，只适合单实例部署；多实例下同一个 Assertion 可能在别的实例被重复消费。
- **`FetchMetadata` 默认只允许 HTTPS**，需要 `AllowInsecureHTTP` 才能用 `http://`。

## 版本与发布

发版由 tag 驱动（Go module proxy 直接消费 tag，不需要发布到任何 registry）：

- `fix:` → patch，`feat:` → minor，破坏性变更在 `0.x` 阶段升 minor；
- `v1.0.0` 之后再出现破坏性变更，需要把模块路径改成 `.../v2` 并同步 import。

## 许可证

[Mozilla Public License 2.0](./LICENSE)
