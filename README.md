# JWT Spring Boot 3 — Nimbus JOSE + JWT & Database Token Management

Bài tập 10 (`WEPR330479`) — Xây dựng ứng dụng xác thực và phân quyền bằng **Spring Boot 3 + Spring Security 6**, chuyển đổi từ `jjwt` sang **Nimbus JOSE + JWT**, và bổ sung đầy đủ **quản lý token trong cơ sở dữ liệu (Refresh Token, Token Rotation, Reuse Detection, Revoke Token)**.

## 1. Nội dung đáp ứng theo yêu cầu bài tập

1. **Làm bài tập ví dụ trong bài giảng `04_JWT.pdf`:**
   - Package `vn.iotstar` với đầy đủ các tầng `entity`, `repository`, `models`, `services`, `configs`, `filter`, `controllers`, `exceptions`, giao diện Thymeleaf (`login.html`, `profile.html`) và jQuery AJAX (`mainjs.js`).
   - Các endpoint gốc: `POST /auth/signup`, `POST /auth/login`, `GET /users/me`, `GET /users/`, `GET /login`, `GET /user/profile`.
   - Xử lý ngoại lệ chuẩn `ProblemDetail` qua `GlobalExceptionHandler`.

2. **Sử dụng thư viện Nimbus JOSE + JWT thay thế `jjwt`:**
   - Gỡ bỏ hoàn toàn `io.jsonwebtoken:*`, sử dụng `com.nimbusds:nimbus-jose-jwt` (`9.47`).
   - Ký JWT bất đối xứng **RS256** với cặp khóa RSA-2048 (`RSAKey` / `JWK`) và `kid` (`key-1`, `key-2`, ...) qua `JwkService` & `RSASSASigner` (cấu hình được `RS256` hoặc `HS256` trong `application.properties`).
   - Xác thực JWT bằng `ConfigurableJWTProcessor` / `DefaultJWTProcessor`, `JWSVerificationKeySelector` và `DefaultJWTClaimsVerifier` (kiểm tra `alg`, chữ ký, `iss`, `aud`, `exp`, `nbf`, `iat`, `jti`, `sub`, chặn `alg=none`).
   - Công khai endpoint JWKS chuẩn RFC 7517 tại `GET /.well-known/jwks.json` (`JwksController`) và hỗ trợ xoay khóa `POST /auth/keys/rotate`.

3. **Quản lý token trong Database (`tokens` & `refresh_tokens`):**
   - Bảng `tokens`: lưu `token`, `token_hash` (SHA-256 unique index), `jti`, `key_id`, `token_family`, `revoked`, `expired`, `revoked_reason`, `ip_address`, `user_agent`, `created_at`, `expires_at`, `revoked_at`.
   - Bảng `refresh_tokens`: lưu `token`, `token_family`, `revoked`, `revoked_reason`, `replaced_by_token`, `ip_address`, `user_agent`, `created_at`, `expiry_date`, `revoked_at`.
   - `JwtAuthenticationFilter` kiểm tra **cả chữ ký/claims bằng Nimbus lẫn trạng thái chưa bị revoke trong DB** trên từng request.
   - `POST /auth/refresh-token`: thực hiện **Refresh Token Rotation** (thu hồi access token cũ, cấp cặp access + refresh token mới trong cùng `token_family`). Nếu phát hiện refresh token đã bị thu hồi được sử dụng lại (**Reuse Detection**), hệ thống lập tức thu hồi toàn bộ token đang hoạt động trong `token_family` đó (`REUSE_DETECTED`) và commit dù ném `TokenRefreshException`.
   - `POST /auth/logout` & `POST /auth/revoke`: hỗ trợ thu hồi theo `tokenId`, `refreshTokenId`, `jti`, chuỗi `token`/`refreshToken`, hoặc `revokeAll: true`.
   - `GET /auth/tokens` & `GET /auth/inspect`: xem toàn bộ trạng thái token trong DB và giải mã header/claims của JWT đang dùng.

## 2. Cấu hình & Chạy ứng dụng

Cấu hình mặc định trong `src/main/resources/application.properties`:
- Cổng: `8005`
- MySQL: `jdbc:mysql://localhost:3306/jwt_springboot3?createDatabaseIfNotExist=true&serverTimezone=UTC&allowPublicKeyRetrieval=true&useSSL=false`
- Bảo mật mật khẩu DB cục bộ: copy `src/main/resources/application-local.properties.example` thành `src/main/resources/application-local.properties` (đã nằm trong `.gitignore`) và điền `spring.datasource.username` / `spring.datasource.password` của máy bạn, hoặc truyền biến môi trường `DB_USERNAME` / `DB_PASSWORD`.

Chạy kiểm thử tự động (H2 in-memory chế độ MySQL):
```bash
mvn test
```

Chạy ứng dụng:
```bash
mvn spring-boot:run
```
Sau đó truy cập `http://localhost:8005/login` hoặc `http://localhost:8005/.well-known/jwks.json`.
