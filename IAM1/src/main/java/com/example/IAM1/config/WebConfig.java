package com.example.IAM1.config;

import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.ResourceHandlerRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

@Configuration
public class WebConfig implements WebMvcConfigurer {

    @Override
    public void addResourceHandlers(ResourceHandlerRegistry registry) {
        // Serve uploaded avatar files from classpath (static folder)
        registry.addResourceHandler("/uploads/avatars/**")
                .addResourceLocations("classpath:/static/uploads/avatars/");
    }
}
