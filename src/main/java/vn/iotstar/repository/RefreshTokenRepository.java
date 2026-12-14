package vn.iotstar.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;
import vn.iotstar.entity.RefreshToken;

import java.util.List;
import java.util.Optional;

@Repository
public interface RefreshTokenRepository extends JpaRepository<RefreshToken, Integer> {

    Optional<RefreshToken> findByToken(String token);

    @Query("""
            SELECT r FROM RefreshToken r
            WHERE r.user.id = :userId AND r.revoked = false
            """)
    List<RefreshToken> findAllActiveByUserId(Integer userId);

    @Query("""
            SELECT r FROM RefreshToken r
            WHERE r.tokenFamily = :tokenFamily AND r.revoked = false
            """)
    List<RefreshToken> findAllActiveByTokenFamily(String tokenFamily);

    List<RefreshToken> findAllByUserIdOrderByCreatedAtDesc(Integer userId);
}
