package com.example.IAM1.Controller;

import com.example.IAM1.entity.User;
import com.example.IAM1.respository.UserRepository;
import com.example.IAM1.service.AuthService;
import com.example.IAM1.service.EmailService;
import jakarta.servlet.http.HttpSession;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.multipart.MultipartFile;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.List;
import java.util.UUID;

@Controller
public class ProfileController {

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private AuthService authService;

    @Autowired
    private EmailService emailService;

    @GetMapping("/profile")
    public String showProfile(HttpSession session, Model model) {
        Object userObj = session.getAttribute("loggedInUser");

        if (userObj == null) {
            return "redirect:/login";
        }

        User user = (User) userObj;

        model.addAttribute("name", user.getName());
        model.addAttribute("email", user.getEmail());
        model.addAttribute("phone", user.getPhone());
        model.addAttribute("address", user.getAddress());
        model.addAttribute("birthdate", user.getBirthdate());
        model.addAttribute("avatar", user.getAvatar());

        // add recent activities to the model
        List<String> activities = authService.getUserActivities(user.getEmail());
        model.addAttribute("activities", activities);

        Object loginSuccess = session.getAttribute("loginSuccess");

        if (loginSuccess != null) {
            model.addAttribute("loginSuccess", true);
            session.removeAttribute("loginSuccess");
        }

        return "profile";   
    }

    @RequestMapping("/logout")
    @PostMapping
    public String logout(HttpSession session, RedirectAttributes redirectAttributes) {
        Object userObj = session.getAttribute("loggedInUser");
        if (userObj instanceof User) {
            // record logout before invalidating session
            authService.logActivity(((User) userObj).getEmail(), "Đăng xuất");
        }
        redirectAttributes.addFlashAttribute("logoutSuccess", true);
        session.invalidate();
        return "redirect:/login";
    }

    @GetMapping("/edit-profile")
    public String showEditProfile(HttpSession session, Model model) {
        Object userObj = session.getAttribute("loggedInUser");

        if (userObj == null) {
            return "redirect:/login";
        }

        User user = (User) userObj;
        model.addAttribute("user", user);

        return "edit-profile";
    }

    @PostMapping("/update-profile")
    public String updateProfile(HttpSession session, 
                               @RequestParam(required = false) String name,
                               @RequestParam(required = false) String email,
                               @RequestParam(required = false) String phone,
                               @RequestParam(required = false) String address,
                               @RequestParam(required = false) String birthdate,
                               Model model,
                               RedirectAttributes redirectAttributes) {
        Object userObj = session.getAttribute("loggedInUser");

        if (userObj == null) {
            return "redirect:/login";
        }

        User user = (User) userObj;

        // Validation
        if (name == null || name.trim().isEmpty()) {
            model.addAttribute("error", "Tên không được để trống");
            model.addAttribute("user", user);
            model.addAttribute("formName", name);
            model.addAttribute("formEmail", email);
            model.addAttribute("formPhone", phone);
            model.addAttribute("formAddress", address);
            model.addAttribute("formBirthdate", birthdate);
            return "edit-profile";
        }

        if (email == null || email.trim().isEmpty() || !email.contains("@")) {
            model.addAttribute("error", "Email không hợp lệ");
            model.addAttribute("user", user);
            model.addAttribute("formName", name);
            model.addAttribute("formEmail", email);
            model.addAttribute("formPhone", phone);
            model.addAttribute("formAddress", address);
            model.addAttribute("formBirthdate", birthdate);
            return "edit-profile";
        }

        if (phone == null || phone.trim().isEmpty() || !phone.matches("\\d{10,11}")) {
            model.addAttribute("error", "Số điện thoại phải có 10-11 chữ số");
            model.addAttribute("user", user);
            model.addAttribute("formName", name);
            model.addAttribute("formEmail", email);
            model.addAttribute("formPhone", phone);
            model.addAttribute("formAddress", address);
            model.addAttribute("formBirthdate", birthdate);
            return "edit-profile";
        }

        if (address == null || address.trim().isEmpty()) {
            model.addAttribute("error", "Địa chỉ không được để trống");
            model.addAttribute("user", user);
            model.addAttribute("formName", name);
            model.addAttribute("formEmail", email);
            model.addAttribute("formPhone", phone);
            model.addAttribute("formAddress", address);
            model.addAttribute("formBirthdate", birthdate);
            return "edit-profile";
        }

        // Update user
        user.setName(name.trim());
        user.setEmail(email.trim());
        user.setPhone(phone.trim());
        user.setAddress(address.trim());
        user.setBirthdate(birthdate);
        userRepository.save(user);
        authService.logActivity(user.getEmail(), "UPDATE_PROFILE");

        // Gửi email thông báo cập nhật thông tin
        emailService.sendProfileUpdateNotification(user.getEmail(), user.getName());

        session.setAttribute("loggedInUser", user);
        redirectAttributes.addFlashAttribute("updateSuccess", true);

        return "redirect:/profile";
    }

    @PostMapping("/upload-avatar")
    public String uploadAvatar(HttpSession session,
                               @RequestParam("avatar") MultipartFile file,
                               RedirectAttributes redirectAttributes) {
        Object userObj = session.getAttribute("loggedInUser");
        if (userObj == null) {
            System.err.println("[ProfileController] uploadAvatar: No user in session - redirecting to login");
            return "redirect:/login";
        }

        User user = (User) userObj;
        System.out.println("[ProfileController] uploadAvatar: User " + user.getEmail() + " uploading avatar");

        // Validate file
        if (file.isEmpty()) {
            redirectAttributes.addFlashAttribute("error", "Vui lòng chọn file ảnh");
            return "redirect:/profile";
        }

        // Validate file type
        String contentType = file.getContentType();
        if (contentType == null || !contentType.startsWith("image/")) {
            redirectAttributes.addFlashAttribute("error", "Chỉ chấp nhận file ảnh");
            return "redirect:/profile";
        }

        // Validate file size (max 5MB)
        long fileSize = file.getSize();
        if (fileSize > 5 * 1024 * 1024) { // 5MB
            redirectAttributes.addFlashAttribute("error", "Kích thước file không được vượt quá 5MB");
            return "redirect:/profile";
        }

        try {
            // Get file extension
            String originalFilename = file.getOriginalFilename();
            String extension = "";
            if (originalFilename != null && originalFilename.contains(".")) {
                extension = originalFilename.substring(originalFilename.lastIndexOf("."));
            }

            // Generate unique filename
            String filename = UUID.randomUUID().toString() + extension;

            // Create upload directory - use relative path from project root
            // Try multiple locations to ensure file is saved
            Path uploadDir = null;
            Path[] possiblePaths = {
                Paths.get("IAM1/src/main/resources/static/uploads/avatars"),
            
            };
            
            // Find first writable directory
            for (Path path : possiblePaths) {
                try {
                    if (!Files.exists(path)) {
                        Files.createDirectories(path);
                    }
                    // Test if writable
                    Path testFile = path.resolve(".test");
                    Files.createFile(testFile);
                    Files.delete(testFile);
                    uploadDir = path;
                    break;
                } catch (Exception e) {
                    // Try next path
                    continue;
                }
            }
            
            if (uploadDir == null) {
                throw new IOException("Cannot create upload directory");
            }

            // Save file
            Path filePath = uploadDir.resolve(filename);
            Files.copy(file.getInputStream(), filePath, StandardCopyOption.REPLACE_EXISTING);

            // Delete old avatar if exists
            if (user.getAvatar() != null && !user.getAvatar().isEmpty()) {
                try {
                    String oldFilename = user.getAvatar().substring(user.getAvatar().lastIndexOf("/") + 1);
                    Path oldFilePath = uploadDir.resolve(oldFilename);
                    if (Files.exists(oldFilePath)) {
                        Files.delete(oldFilePath);
                    }
                } catch (Exception e) {
                    // Ignore if can't delete old file
                }
            }

            // Update user avatar path
            String avatarPath = "/uploads/avatars/" + filename;
            user.setAvatar(avatarPath);
            userRepository.save(user);
            
            // Reload user from database to get fresh entity (important for session)
            User updatedUser = userRepository.findByEmail(user.getEmail())
                    .orElse(user); // Fallback to original user if not found
            
            // Update session with fresh user object - CRITICAL to prevent logout
            session.setAttribute("loggedInUser", updatedUser);
            System.out.println("[ProfileController] uploadAvatar: Session updated with user " + updatedUser.getEmail());
            
            // Log activity
            authService.logActivity(updatedUser.getEmail(), "Tải ảnh");
            
            redirectAttributes.addFlashAttribute("updateSuccess", true);
            redirectAttributes.addFlashAttribute("message", "Cập nhật ảnh đại diện thành công");
            System.out.println("[ProfileController] uploadAvatar: Success for " + updatedUser.getEmail());

        } catch (Exception e) {
            System.err.println("[ProfileController] Error uploading avatar: " + e.getMessage());
            e.printStackTrace();
            
            // IMPORTANT: Keep user in session even if upload fails
            // Restore user to session to prevent logout
            if (user != null) {
                Object currentUser = session.getAttribute("loggedInUser");
                if (currentUser == null) {
                    System.err.println("[ProfileController] uploadAvatar: User lost from session, restoring...");
                    session.setAttribute("loggedInUser", user);
                } else {
                    System.out.println("[ProfileController] uploadAvatar: User still in session: " + ((User)currentUser).getEmail());
                }
            }
            
            redirectAttributes.addFlashAttribute("error", "Lỗi khi upload ảnh: " + e.getMessage());
        }
        
        // FINAL CHECK: Ensure user is always in session before redirect
        Object finalUserCheck = session.getAttribute("loggedInUser");
        if (finalUserCheck == null && user != null) {
            System.err.println("[ProfileController] uploadAvatar: CRITICAL - User lost from session before redirect, restoring...");
            session.setAttribute("loggedInUser", user);
        }
        
        System.out.println("[ProfileController] uploadAvatar: Redirecting to profile, session user: " + 
                          (session.getAttribute("loggedInUser") != null ? ((User)session.getAttribute("loggedInUser")).getEmail() : "NULL"));

        return "redirect:/profile";
    }

    @GetMapping("/change-password")
    public String showChangePassword(HttpSession session, Model model) {
        Object userObj = session.getAttribute("loggedInUser");
        if (userObj == null) {
            return "redirect:/login";
        }
        return "change-password";
    }

    @PostMapping("/change-password")
    public String changePassword(HttpSession session,
                                 @RequestParam(required = false) String oldPassword,
                                 @RequestParam(required = false) String newPassword,
                                 @RequestParam(required = false) String confirmPassword,
                                 Model model,
                                 RedirectAttributes redirectAttributes) {
        Object userObj = session.getAttribute("loggedInUser");
        if (userObj == null) {
            return "redirect:/login";
        }

        User user = (User) userObj;

        // Basic validation
        if (oldPassword == null || oldPassword.trim().isEmpty()) {
            model.addAttribute("changeError", "Vui lòng nhập mật khẩu cũ");
            return "change-password";
        }
        if (newPassword == null || newPassword.trim().isEmpty()) {
            model.addAttribute("changeError", "Vui lòng nhập mật khẩu mới");
            return "change-password";
        }
        if (!newPassword.equals(confirmPassword)) {
            model.addAttribute("changeError", "Mật khẩu mới và xác nhận không khớp");
            return "change-password";
        }
        if (newPassword.length() < 6) {
            model.addAttribute("changeError", "Mật khẩu mới phải có ít nhất 6 ký tự");
            return "change-password";
        }

        boolean ok = authService.changePassword(user, oldPassword, newPassword);
        if (!ok) {
            model.addAttribute("changeError", "Mật khẩu cũ không đúng");
            return "change-password";
        }

        // Log password change activity
        authService.logActivity(user.getEmail(), "CHANGE_PASSWORD");

        // Reload user from database
        User updatedUser = userRepository.findByEmail(user.getEmail()).orElse(user);
        
        // Gửi email thông báo đổi mật khẩu
        emailService.sendPasswordChangeNotification(updatedUser.getEmail(), updatedUser.getName());

        session.setAttribute("loggedInUser", updatedUser);
        redirectAttributes.addFlashAttribute("changeSuccess", true);
        return "redirect:/profile";
    }

    @GetMapping("/forgot-password")
    public String showForgotPassword() {
        return "forgot-password";
    }

    @PostMapping("/forgot-password")
    public String handleForgotPassword(@RequestParam(required = false) String email,
                                       Model model,
                                       RedirectAttributes redirectAttributes) {
        if (email == null || email.trim().isEmpty()) {
            model.addAttribute("fpError", "Vui lòng nhập email");
            return "forgot-password";
        }

        var userOpt = userRepository.findByEmail(email.trim());
        if (userOpt.isEmpty()) {
            model.addAttribute("fpError", "Email không tồn tại");
            return "forgot-password";
        }

        authService.createPasswordResetCode(email.trim());
        // chuyển hướng đến trang reset-password với email đã được mã hóa trên query param
        String encodedEmail = URLEncoder.encode(email.trim(), StandardCharsets.UTF_8);
        return "redirect:/reset-password?email=" + encodedEmail;
    }

    @GetMapping("/reset-password")
    public String showResetPassword(@RequestParam(required = false) String email, Model model) {
        model.addAttribute("email", email);
        return "reset-password";
    }

    @PostMapping("/reset-password")
    public String handleResetPassword(@RequestParam String email,
                                      @RequestParam String code,
                                      @RequestParam String newPassword,
                                      @RequestParam String confirmPassword,
                                      Model model,
                                      RedirectAttributes redirectAttributes) {
        if (email == null || email.trim().isEmpty()) {
            model.addAttribute("rpError", "Email không hợp lệ");
            return "reset-password";
        }
        if (code == null || code.trim().isEmpty()) {
            model.addAttribute("rpError", "Vui lòng nhập mã xác nhận");
            model.addAttribute("email", email);
            return "reset-password";
        }
        if (newPassword == null || newPassword.length() < 6) {
            model.addAttribute("rpError", "Mật khẩu mới phải có ít nhất 6 ký tự");
            model.addAttribute("email", email);
            return "reset-password";
        }
        if (!newPassword.equals(confirmPassword)) {
            model.addAttribute("rpError", "Mật khẩu xác nhận không khớp");
            model.addAttribute("email", email);
            return "reset-password";
        }

        boolean ok = authService.resetPasswordWithCode(email.trim(), code.trim(), newPassword);
        if (!ok) {
            model.addAttribute("rpError", "Mã xác nhận không hợp lệ hoặc đã hết hạn");
            model.addAttribute("email", email);
            return "reset-password";
        }

        redirectAttributes.addFlashAttribute("resetSuccess", true);
        return "redirect:/login";
    }
}
