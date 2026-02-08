package xyz.tomorrowlearncamp.bookking.domain.user.auth.service;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.annotation.Transactional;

import xyz.tomorrowlearncamp.bookking.common.jwt.JwtProvider;
import xyz.tomorrowlearncamp.bookking.domain.user.auth.dto.AccessTokenResponse;
import xyz.tomorrowlearncamp.bookking.domain.user.auth.dto.LoginRequest;
import xyz.tomorrowlearncamp.bookking.domain.user.auth.dto.LoginResponse;
import xyz.tomorrowlearncamp.bookking.domain.user.auth.entity.RefreshToken;
import xyz.tomorrowlearncamp.bookking.domain.user.auth.repository.RefreshTokenRepository;
import xyz.tomorrowlearncamp.bookking.domain.user.auth.repository.UserRepository;
import xyz.tomorrowlearncamp.bookking.domain.user.entity.User;

import java.util.Date;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@SpringBootTest
@Transactional
class AuthServiceTest {

    @Autowired
    private AuthService authService;

    @MockBean
    private AuthenticationManagerBuilder authenticationManagerBuilder;

    @MockBean
    private JwtProvider jwtProvider;

    @MockBean
    private RefreshTokenRepository refreshTokenRepository;

    @MockBean
    private UserRepository userRepository; // Mock UserRepository

    @Autowired
    private PasswordEncoder passwordEncoder; // For creating mock User entity

    private static final String TEST_EMAIL = "test@example.com";
    private static final String TEST_PASSWORD = "password123";
    private static final String TEST_ENCODED_PASSWORD = "encoded_password";
    private static final String TEST_ACCESS_TOKEN = "test_access_token";
    private static final String TEST_REFRESH_TOKEN = "test_refresh_token";
    private static final long REFRESH_TOKEN_VALIDITY_MS = 7 * 24 * 60 * 60 * 1000L; // 7 days in milliseconds

    @BeforeEach
    void setUp() {
        // Mock User entity
        User mockUser = User.builder()
                .email(TEST_EMAIL)
                .password(TEST_ENCODED_PASSWORD) // Store encoded password
                .build();

        // Mock UserRepository behavior
        when(userRepository.findByEmail(TEST_EMAIL)).thenReturn(Optional.of(mockUser));

        // Mock AuthenticationManagerBuilder behavior for login
        Authentication authentication = createMockAuthentication(TEST_EMAIL);
        when(authenticationManagerBuilder.getObject().authenticate(any(UsernamePasswordAuthenticationToken.class)))
                .thenReturn(authentication);

        // Mock JwtProvider behavior for token creation
        when(jwtProvider.createAccessToken(any(Authentication.class)))
                .thenReturn(TEST_ACCESS_TOKEN);
        when(jwtProvider.createRefreshToken(any(Authentication.class)))
                .thenReturn(TEST_REFRESH_TOKEN);

        // Mock JwtProvider behavior for token validation and username extraction
        when(jwtProvider.validateToken(TEST_REFRESH_TOKEN)).thenReturn(true);
        when(jwtProvider.getUsername(TEST_REFRESH_TOKEN)).thenReturn(TEST_EMAIL);
        when(jwtProvider.getExpirationDate(TEST_REFRESH_TOKEN)).thenReturn(new Date(System.currentTimeMillis() + REFRESH_TOKEN_VALIDITY_MS));

        // Mock RefreshTokenRepository behavior
        RefreshToken mockRefreshToken = RefreshToken.builder().key(TEST_EMAIL).token(TEST_REFRESH_TOKEN).build();
        when(refreshTokenRepository.findByToken(TEST_REFRESH_TOKEN)).thenReturn(Optional.of(mockRefreshToken));
        when(refreshTokenRepository.findByKey(TEST_EMAIL)).thenReturn(Optional.of(mockRefreshToken));
        doNothing().when(refreshTokenRepository).save(any(RefreshToken.class));
        doNothing().when(refreshTokenRepository).deleteByToken(anyString());
        doNothing().when(refreshTokenRepository).deleteByKey(anyString());
    }

    // Helper method to create a mock Authentication object
    private Authentication createMockAuthentication(String email) {
        UserDetails userDetails = new User(email, TEST_ENCODED_PASSWORD, List.of(() -> "ROLE_USER")); // Example role
        return new UsernamePasswordAuthenticationToken(userDetails, TEST_PASSWORD, userDetails.getAuthorities());
    }

    @Test
    @DisplayName("로그인 성공 및 토큰 발급 테스트")
    void testSuccessfulLoginAndTokenIssuance() {
        LoginRequest request = new LoginRequest(TEST_EMAIL, TEST_PASSWORD);

        LoginResponse response = authService.login(request);

        assertNotNull(response);
        assertEquals("Bearer", response.getGrantType());
        assertEquals(TEST_ACCESS_TOKEN, response.getAccessToken());
        assertEquals(TEST_REFRESH_TOKEN, response.getRefreshToken());
        assertEquals(TEST_EMAIL, response.getEmail());

        // Verify that the necessary methods were called
        verify(authenticationManagerBuilder.getObject()).authenticate(any(UsernamePasswordAuthenticationToken.class));
        verify(jwtProvider).createRefreshToken(any(Authentication.class));
        verify(jwtProvider).createAccessToken(any(Authentication.class));
        verify(refreshTokenRepository).save(any(RefreshToken.class));
    }

    @Test
    @DisplayName("로그인 실패 - 잘못된 비밀번호")
    void testLoginWithInvalidPassword() {
        LoginRequest request = new LoginRequest(TEST_EMAIL, "wrong_password");

        // Mock authenticationManagerBuilder to throw an exception for invalid credentials
        when(authenticationManagerBuilder.getObject().authenticate(any(UsernamePasswordAuthenticationToken.class)))
                .thenThrow(new org.springframework.security.core.AuthenticationException("Invalid credentials") {});

        // Assert that an exception is thrown
        assertThrows(org.springframework.security.core.AuthenticationException.class, () -> {
            authService.login(request);
        });

        // Verify that token creation and repository save were NOT called
        verify(jwtProvider, never()).createRefreshToken(any(Authentication.class));
        verify(jwtProvider, never()).createAccessToken(any(Authentication.class));
        verify(refreshTokenRepository, never()).save(any(RefreshToken.class));
    }

    @Test
    @DisplayName("Access Token 재발급 성공 테스트")
    void testAccessTokenRefreshSuccess() {
        // Mock JwtProvider to return a new Access Token for refresh
        String newAccessToken = "new_test_access_token";
        Authentication authentication = createMockAuthentication(TEST_EMAIL);
        when(jwtProvider.createAccessToken(any(Authentication.class))).thenReturn(newAccessToken);

        // Mock JwtProvider's getUsername to return the correct email for the given refresh token
        when(jwtProvider.getUsername(TEST_REFRESH_TOKEN)).thenReturn(TEST_EMAIL);
        // Mock JwtProvider's validateToken to return true for the refresh token
        when(jwtProvider.validateToken(TEST_REFRESH_TOKEN)).thenReturn(true);
        // Mock RefreshTokenRepository to find the token
        RefreshToken mockRefreshToken = RefreshToken.builder().key(TEST_EMAIL).token(TEST_REFRESH_TOKEN).build();
        when(refreshTokenRepository.findByToken(TEST_REFRESH_TOKEN)).thenReturn(Optional.of(mockRefreshToken));

        AccessTokenResponse response = authService.reissueAccessToken(TEST_REFRESH_TOKEN);

        assertNotNull(response);
        assertEquals("Bearer", response.getGrantType());
        assertEquals(newAccessToken, response.getAccessToken());

        // Verify that the necessary methods were called
        verify(jwtProvider).validateToken(TEST_REFRESH_TOKEN);
        verify(jwtProvider).getUsername(TEST_REFRESH_TOKEN);
        verify(refreshTokenRepository).findByToken(TEST_REFRESH_TOKEN);
        verify(jwtProvider).createAccessToken(any(Authentication.class)); // Ensure new access token is created
    }

    @Test
    @DisplayName("Access Token 재발급 실패 - 만료된 Refresh Token")
    void testAccessTokenRefreshWithExpiredToken() {
        // Mock JwtProvider to return false for validateToken
        when(jwtProvider.validateToken(TEST_REFRESH_TOKEN)).thenReturn(false);

        // Assert that an IllegalArgumentException is thrown
        assertThrows(IllegalArgumentException.class, () -> {
            authService.reissueAccessToken(TEST_REFRESH_TOKEN);
        }, "Invalid or expired refresh token");

        // Verify that repository and token creation methods were not called
        verify(refreshTokenRepository, never()).findByToken(anyString());
        verify(jwtProvider, never()).createAccessToken(any(Authentication.class));
    }

    @Test
    @DisplayName("Access Token 재발급 실패 - 존재하지 않는 Refresh Token")
    void testAccessTokenRefreshWithNonExistentToken() {
        String nonExistentToken = "non_existent_token";
        when(jwtProvider.validateToken(nonExistentToken)).thenReturn(true);
        when(jwtProvider.getUsername(nonExistentToken)).thenReturn(TEST_EMAIL);
        // Mock RefreshTokenRepository to return an empty Optional
        when(refreshTokenRepository.findByToken(nonExistentToken)).thenReturn(Optional.empty());

        assertThrows(IllegalArgumentException.class, () -> {
            authService.reissueAccessToken(nonExistentToken);
        }, "Refresh token information does not match or token not found.");

        verify(refreshTokenRepository).findByToken(nonExistentToken);
        verify(jwtProvider, never()).createAccessToken(any(Authentication.class));
    }

    @Test
    @DisplayName("Access Token 재발급 실패 - Refresh Token과 사용자 불일치")
    void testAccessTokenRefreshWithMismatchedUser() {
        String otherEmail = "other@example.com";
        when(jwtProvider.validateToken(TEST_REFRESH_TOKEN)).thenReturn(true);
        when(jwtProvider.getUsername(TEST_REFRESH_TOKEN)).thenReturn(otherEmail); // Mismatched email

        // Mock RefreshTokenRepository to return a token associated with the other email
        RefreshToken mockRefreshToken = RefreshToken.builder().key(otherEmail).token(TEST_REFRESH_TOKEN).build();
        when(refreshTokenRepository.findByToken(TEST_REFRESH_TOKEN)).thenReturn(Optional.of(mockRefreshToken));

        assertThrows(IllegalArgumentException.class, () -> {
            authService.reissueAccessToken(TEST_REFRESH_TOKEN);
        }, "Refresh token information does not match or token not found.");

        verify(refreshTokenRepository).findByToken(TEST_REFRESH_TOKEN);
        verify(jwtProvider, never()).createAccessToken(any(Authentication.class));
    }

    @Test
    @DisplayName("로그아웃 성공 테스트")
    void testLogoutSuccess() {
        // Mock JwtProvider to validate the token
        when(jwtProvider.validateToken(TEST_REFRESH_TOKEN)).thenReturn(true);
        doNothing().when(refreshTokenRepository).deleteByToken(TEST_REFRESH_TOKEN);

        authService.logout(TEST_REFRESH_TOKEN);

        // Verify that deleteByToken was called
        verify(refreshTokenRepository).deleteByToken(TEST_REFRESH_TOKEN);
    }

    @Test
    @DisplayName("로그아웃 실패 - 유효하지 않은 Refresh Token")
    void testLogoutWithInvalidToken() {
        // Mock JwtProvider to return false for validateToken
        when(jwtProvider.validateToken(TEST_REFRESH_TOKEN)).thenReturn(false);

        // Call logout and verify that deleteByToken was NOT called
        authService.logout(TEST_REFRESH_TOKEN);
        verify(refreshTokenRepository, never()).deleteByToken(anyString());
    }

    // Helper method to create a mock UserDetails object for testing
    private UserDetails createMockUserDetails(String email) {
        return new User(email, TEST_ENCODED_PASSWORD, List.of(() -> "ROLE_USER"));
    }
}
