package com.example.IAM1.exception;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.servlet.ModelAndView;

@ControllerAdvice(annotations = Controller.class)
public class MvcExceptionHandler {

    @ExceptionHandler(AccessDeniedException.class)
    public ModelAndView handleForbidden(HttpServletRequest request, AccessDeniedException ex) {
        return errorPage("error/403", 403, "Forbidden", "Bạn không có quyền truy cập trang này.", request.getRequestURI());
    }

    @ExceptionHandler(IllegalArgumentException.class)
    public ModelAndView handleBadRequest(HttpServletRequest request, IllegalArgumentException ex) {
        String msg = ex.getMessage() != null ? ex.getMessage() : "Yêu cầu không hợp lệ.";
        return errorPage("error/400", 400, "Bad Request", msg, request.getRequestURI());
    }

    @ExceptionHandler(Exception.class)
    public ModelAndView handleGeneric(HttpServletRequest request, Exception ex) {
        return errorPage("error", 500, "Internal Server Error", "Hệ thống đang gặp lỗi. Vui lòng thử lại sau.", request.getRequestURI());
    }

    private ModelAndView errorPage(String viewName, int status, String error, String message, String path) {
        ModelAndView mv = new ModelAndView(viewName);
        mv.addObject("status", status);
        mv.addObject("error", error);
        mv.addObject("message", message);
        mv.addObject("path", path);
        return mv;
    }
}

