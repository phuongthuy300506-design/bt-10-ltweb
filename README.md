# JWT Spring Boot 3 - Nimbus JOSE+JWT & Database Token Management

Bài tập thực hành Lập trình Web (`WEPR330479`) - Spring Boot 3 & Spring Security 6:
1. Triển khai ví dụ JWT từ bài giảng (`04_JWT.pdf`).
2. Thay thế thư viện `jjwt` bằng **Nimbus JOSE + JWT** (`com.nimbusds:nimbus-jose-jwt`).
3. Bổ sung quản lý token trong database (`tokens` và `refresh_tokens`): cấp phát, làm mới (`refresh-token` với cơ chế rotation & phát hiện tái sử dụng), thu hồi (`revoke` / `logout`), và kiểm tra trạng thái thu hồi trong `JwtAuthenticationFilter`.

## Công nghệ sử dụng
- Java 21, Spring Boot 3.3.5
- Spring Security 6 (Stateless JWT Filter)
- Spring Data JPA + MySQL (`jwt_springboot3`)
- Nimbus JOSE + JWT (`9.47`) — `SignedJWT`, `JWSHeader` (`HS256`), `JWTClaimsSet` (`sub`, `iss`, `iat`, `exp`, `jti`), `MACSigner`, `MACVerifier`
- Thymeleaf + Bootstrap 5 + jQuery AJAX

## Cấu hình Database & Chạy ứng dụng
Cấu hình mặc định trong `src/main/resources/application.properties`:
- Port: `8005`
- MySQL URL: `jdbc:mysql://localhost:3306/jwt_springboot3?createDatabaseIfNotExist=true&serverTimezone=UTC&allowPublicKeyRetrieval=true&useSSL=false`
- Username / Password: `DB_USERNAME` (mặc định `root`), `DB_PASSWORD` (mặc định `1234567@a$`)

Chạy test tự động (sử dụng H2 in-memory):
```bash
mvn test
```

Chạy ứng dụng:
```bash
mvn spring-boot:run
```

## Danh sách API & Giao diện
- `GET /login`, `GET /user/profile`: Giao diện AJAX đăng ký, đăng nhập, xem profile, refresh token, revoke/logout và xem bảng token trong database.
- `POST /auth/signup`: Đăng ký tài khoản mới.
- `POST /auth/login`: Đăng nhập, sinh Access Token (Nimbus JWT) và Refresh Token (lưu DB).
- `POST /auth/refresh-token`: Đổi Refresh Token hợp lệ lấy cặp Access Token + Refresh Token mới (Refresh Token cũ bị thu hồi và đánh dấu `replacedByToken`).
- `POST /auth/logout`: Thu hồi Access Token hiện tại và Refresh Token tương ứng trong DB.
- `POST /auth/revoke`: Thu hồi Access Token / Refresh Token chỉ định hoặc toàn bộ token của user (`revokeAll: true`).
- `GET /auth/tokens`: Xem danh sách Access Token & Refresh Token của user hiện tại trong DB.
- `GET /users/me`, `GET /users/`: Endpoint bảo vệ bởi Nimbus JWT + kiểm tra trạng thái token chưa bị revoke trong DB.
