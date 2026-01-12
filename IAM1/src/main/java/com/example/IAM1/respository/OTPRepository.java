package com.example.IAM1.respository;

import com.example.IAM1.entity.OTP;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;
import java.util.Optional;

@Repository
public interface OTPRepository extends JpaRepository<OTP, Long> {
    
    // Tìm OTP chưa sử dụng và chưa hết hạn theo email và code
    @Query("SELECT o FROM OTP o WHERE o.email = :email AND o.code = :code AND o.used = false AND o.expiresAt > :now")
    Optional<OTP> findValidOTP(@Param("email") String email, @Param("code") String code, @Param("now") LocalDateTime now);
    
    // Xóa các OTP đã hết hạn
    @Modifying
    @Query("DELETE FROM OTP o WHERE o.expiresAt < :now")
    void deleteExpiredOTPs(@Param("now") LocalDateTime now);
    
    // Đánh dấu tất cả OTP của email là đã sử dụng (khi verify thành công)
    @Modifying(clearAutomatically = true, flushAutomatically = true)
    @Query("UPDATE OTP o SET o.used = true WHERE o.email = :email AND o.used = false")
    void invalidateAllOTPsForEmail(@Param("email") String email);
    
    // Đếm số lượng OTP chưa sử dụng của một email
    long countByEmailAndUsedFalse(String email);
}
