package com.example.IAM1.respository;

import com.example.IAM1.entity.Activity;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface ActivityRepository extends JpaRepository<Activity, Long> {
    
    // Tìm tất cả activities của một user, sắp xếp theo thời gian mới nhất
    List<Activity> findByEmailOrderByTimestampDesc(String email);
    
    // Lấy N activities mới nhất của một user (sử dụng Pageable để limit)
    List<Activity> findByEmailOrderByTimestampDesc(String email, Pageable pageable);
    
    // Đếm số lượng activities của một user
    long countByEmail(String email);
    
    // Xóa activities cũ hơn một ngày (optional - để cleanup)
    @Query("DELETE FROM Activity a WHERE a.timestamp < :beforeDate")
    void deleteActivitiesBefore(@Param("beforeDate") java.time.LocalDateTime beforeDate);
    
    // Xóa tất cả activities của một user (optional - để cleanup)
    void deleteByEmail(String email);
}
