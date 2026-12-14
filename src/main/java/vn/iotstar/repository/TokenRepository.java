package vn.iotstar.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.stereotype.Repository;
import vn.iotstar.entity.Token;

import java.util.List;
import java.util.Optional;

@Repository
public interface TokenRepository extends JpaRepository<Token, Integer> {

    @Query("""
            SELECT t FROM Token t
            WHERE t.user.id = :userId AND t.expired = false AND t.revoked = false
            """)
    List<Token> findAllValidTokenByUser(Integer userId);

    List<Token> findAllByUserIdOrderByCreatedAtDesc(Integer userId);

    Optional<Token> findByToken(String token);

    Optional<Token> findByJti(String jti);
}
