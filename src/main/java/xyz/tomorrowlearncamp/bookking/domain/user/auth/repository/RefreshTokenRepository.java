package xyz.tomorrowlearncamp.bookking.domain.user.auth.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import xyz.tomorrowlearncamp.bookking.domain.user.auth.entity.RefreshToken;

import java.util.Optional;

@Repository
public interface RefreshTokenRepository extends JpaRepository<RefreshToken, Long> {

    Optional<RefreshToken> findByToken(String token);

    // 사용자 식별자(key)로 Refresh Token 조회 (선택적)
    Optional<RefreshToken> findByKey(String key);

    // Refresh Token 삭제 (토큰 값으로 삭제)
    void deleteByToken(String token);

    // 사용자 식별자(key)로 Refresh Token 삭제 (선택적)
    void deleteByKey(String key);
}
