package xyz.tomorrowlearncamp.bookking.domain.user.auth.service;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.authentication.builders.AuthenticationManagerBuilder;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import xyz.tomorrowlearncamp.bookking.common.jwt.JwtProvider;
import xyz.tomorrowlearncamp.bookking.common.util.LogUtil;
import xyz.tomorrowlearncamp.bookking.domain.user.auth.dto.AccessTokenResponse;
import xyz.tomorrowlearncamp.bookking.domain.user.auth.dto.LoginRequest;
import xyz.tomorrowlearncamp.bookking.domain.user.auth.dto.LoginResponse;
import xyz.tomorrowlearncamp.bookking.domain.user.auth.entity.RefreshToken;
import xyz.tomorrowlearncamp.bookking.domain.user.auth.repository.RefreshTokenRepository;
import xyz.tomorrowlearncamp.bookking.domain.user.auth.repository.UserRepository;

import java.util.Date;
import java.util.Optional;

@Slf4j
@Service
@RequiredArgsConstructor
public class AuthService {

    private final AuthenticationManagerBuilder authenticationManagerBuilder;
    private final JwtProvider jwtProvider;
    private final RefreshTokenRepository refreshTokenRepository;
    private final UserRepository userRepository; // User 엔티티 조회용

    @Transactional
    public LoginResponse login(LoginRequest request) {
        // 1. 사용자 정보 기반으로 Authentication 객체 생성
        UsernamePasswordAuthenticationToken authenticationToken = new UsernamePasswordAuthenticationToken(request.getEmail(), request.getPassword());

        // 2. 실제 검증 (id/password 체크) - UserDetailsService가 동작
        Authentication authentication = authenticationManagerBuilder.getObject().authenticate(authenticationToken);

        // 3. Refresh Token 생성 및 DB 저장
        String refreshToken = jwtProvider.createRefreshToken(authentication);
        RefreshToken refreshTokenEntity = RefreshToken.builder()
                .key(request.getEmail()) // 사용자 이메일을 key로 사용
                .token(refreshToken)
                .build();
        refreshTokenRepository.save(refreshTokenEntity);

        // 4. Access Token 생성
        String accessToken = jwtProvider.createAccessToken(authentication);

        // 5. 로그인 응답 DTO 생성
        return LoginResponse.builder()
                .grantType("Bearer")
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .email(request.getEmail())
                .build();
    }

    @Transactional
    public AccessTokenResponse reissueAccessToken(String refreshTokenValue) {
        // 1. Refresh Token 유효성 검증
        if (!jwtProvider.validateToken(refreshTokenValue)) {
            throw new IllegalArgumentException("Invalid or expired refresh token");
        }

        // 2. DB에서 Refresh Token 조회
        String email = jwtProvider.getUsername(refreshTokenValue);
        Optional<RefreshToken> refreshTokenOptional = refreshTokenRepository.findByToken(refreshTokenValue);

        // 3. 토큰 존재 및 사용자 일치 여부 확인
        if (refreshTokenOptional.isEmpty() || !refreshTokenOptional.get().getKey().equals(email)) {
            throw new IllegalArgumentException("Refresh token information does not match or token not found.");
        }

        // 4. 새로운 Access Token 생성
        // UserDetails 객체는 직접 생성하거나, UserDetailsService를 통해 조회할 수 있습니다.
        // 여기서는 간단하게 UserDetails 객체를 직접 생성합니다.
        // 실제 구현에서는 userRepository.findByEmail(email) 등을 통해 User 엔티티를 조회하고, 이를 기반으로 UserDetails를 생성하는 것이 더 안전합니다.
        UserDetails userDetails = new org.springframework.security.core.userdetails.User(email, "", jwtProvider.getAuthorities(jwtProvider.parseClaims(refreshTokenValue)));
        Authentication authentication = new UsernamePasswordAuthenticationToken(userDetails, refreshTokenValue, userDetails.getAuthorities());
        String newAccessToken = jwtProvider.createAccessToken(authentication);

        // 5. (선택적) Refresh Token 갱신 로직
        // 예: 일정 기간이 지나면 Refresh Token도 새로 발급하여 DB에 저장
        // 여기서는 기존 Refresh Token을 그대로 사용합니다.

        return AccessTokenResponse.builder()
                .grantType("Bearer")
                .accessToken(newAccessToken)
                .build();
    }

    // 로그아웃 처리 (Refresh Token 삭제)
    @Transactional
    public void logout(String refreshTokenValue) {
        // 1. Refresh Token 유효성 검증 (선택 사항이지만, 잘못된 토큰 처리 방지)
        if (!jwtProvider.validateToken(refreshTokenValue)) {
            log.warn("Attempted to logout with invalid or expired refresh token.");
            return;
        }

        // 2. DB에서 Refresh Token 삭제
        refreshTokenRepository.deleteByToken(refreshTokenValue);
        log.info(LogUtil.format("Refresh token logged out and deleted: {}", refreshTokenValue));
    }

    // Helper method to parse claims from token (used in reissueAccessToken)
    // This method should ideally be part of JwtProvider, but for demonstration, it's here.
    // Consider refactoring this to JwtProvider for better separation of concerns.
    private Claims parseClaims(String token) {
        try {
            return jwtProvider.getClaims(token); // Assuming JwtProvider has a getClaims method
        } catch (Exception e) {
            log.error("Error parsing claims from token: {}", e.getMessage());
            return null;
        }
    }
}
