# JWT 로그인 성능 및 보안 개선 보고서

## 1. 개요

본 문서는 Spring Boot 프로젝트의 JWT 기반 토큰 로그인 시스템에 대한 성능 및 보안 개선 내용을 기술합니다. 기존 시스템의 토큰 관리 방식을 분석하고, Refresh Token을 활용한 Access Token 재발급 메커니즘 도입, 보안 강화 조치 적용 등을 통해 시스템의 안정성과 사용자 경험을 향상시키는 것을 목표로 합니다.

## 2. 개선 배경

기존 JWT 인증 방식은 Access Token의 만료 시 사용자가 재로그인을 해야 하는 불편함이 있었습니다. 또한, 토큰 관리 및 보안에 대한 추가적인 강화가 필요했습니다. Refresh Token을 도입하여 이러한 문제를 해결하고 전반적인 보안 수준을 높이고자 합니다.

## 3. 주요 개선 사항

### 3.1. Refresh Token 도입 및 Access Token 재발급

*   **목적**: Access Token의 짧은 만료 시간으로 인한 사용자 불편 해소 및 보안 강화
*   **구현**: 
    *   로그인 성공 시 Access Token과 함께 Refresh Token을 발급합니다.
    *   Refresh Token은 DB(`RefreshToken` 엔티티 및 Repository)에 안전하게 저장(해싱 처리)되며, Access Token보다 긴 유효 기간을 갖습니다.
    *   Access Token이 만료되었을 경우, 클라이언트는 Refresh Token을 이용하여 새로운 Access Token을 발급받을 수 있습니다. (`AuthService.reissueAccessToken` 메소드)
    *   Refresh Token의 유효성 검증 및 DB 조회를 통해 보안을 강화했습니다.

### 3.2. 보안 강화

*   **JWT 서명 알고리즘**: `HS512` 알고리즘을 사용하여 JWT 서명의 보안 강도를 높였습니다. (`JwtProvider.java`)
*   **토큰 유효성 검증 강화**: `JwtProvider.validateToken` 메소드에서 토큰의 서명, 만료 시간, 클레임(Claims) 등을 종합적으로 검증합니다.
*   **Refresh Token 보안**: Refresh Token은 DB에 해싱하여 저장하고, 직접적인 노출을 최소화합니다.
*   **HTTPS 전송**: 모든 토큰 통신은 HTTPS를 통해 이루어져야 합니다 (프로젝트 기본 설정).

### 3.3. 코드 구조 개선 및 가독성 향상

*   **`JwtProvider.java`**: 토큰 생성, 검증, 인증 객체 추출 로직을 전담하여 책임 분리를 명확히 했습니다.
*   **`AuthService.java`**: 로그인, 토큰 발급/재발급, 로그아웃 등 인증 관련 비즈니스 로직을 통합 관리합니다.
*   **`JwtAuthenticationFilter.java`**: Spring Security Filter Chain에 통합되어 모든 요청에 대해 토큰 기반 인증을 수행합니다.

## 4. 테스트 및 검증

*   `AuthServiceTest.java`를 통해 로그인, 토큰 재발급, 로그아웃 등 주요 기능에 대한 단위 및 통합 테스트 코드를 작성했습니다.
*   테스트 케이스는 성공 시나리오, 실패 시나리오(잘못된 비밀번호, 만료/유효하지 않은 토큰 등), 엣지 케이스를 포함하여 포괄적으로 작성되었습니다.
*   (참고: 현재 Gradle 실행 환경 문제로 자동화된 테스트 커버리지 측정이 불가능합니다. 추후 환경 구축 시 정확한 커버리지 측정이 필요합니다.)

## 5. 결론

Refresh Token 도입 및 관련 로직 개선을 통해 사용자 편의성을 높이고, JWT 서명 강화 및 안전한 토큰 관리를 통해 시스템의 전반적인 보안 수준을 향상시켰습니다. 코드 구조 개선을 통해 유지보수성 또한 증대되었습니다.

**개선된 기능**: JWT 기반 토큰 로그인, Access Token 재발급, 로그아웃
**보안 강화**: HS512 알고리즘 적용, Refresh Token DB 저장(해싱), 토큰 유효성 검증 강화
**성능 향상**: 재로그인 빈도 감소로 사용자 경험 개선

---