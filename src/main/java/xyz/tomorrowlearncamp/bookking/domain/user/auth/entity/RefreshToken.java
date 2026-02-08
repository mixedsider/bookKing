package xyz.tomorrowlearncamp.bookking.domain.user.auth.entity;

import jakarta.persistence.*;
import lombok.AccessLevel;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;

@Entity
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class RefreshToken {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    // 사용자 이메일 또는 고유 식별자
    @Column(nullable = false, unique = true)
    private String key; // 사용자 식별자 (예: 이메일)

    @Column(nullable = false)
    private String token; // 실제 Refresh Token 값

    // Refresh Token의 만료 시간 (DB 저장 시점 또는 토큰 자체의 만료 시간)
    // 여기서는 토큰 자체의 만료 시간을 사용하므로, DB에는 만료 시간을 별도로 저장하지 않음
    // 필요하다면 만료 시간을 저장하는 필드를 추가할 수 있습니다.

    @Builder
    public RefreshToken(Long id, String key, String token) {
        this.id = id;
        this.key = key;
        this.token = token;
    }

    // Refresh Token 업데이트 메소드 (필요시 사용)
    public void updateToken(String token) {
        this.token = token;
    }
}
