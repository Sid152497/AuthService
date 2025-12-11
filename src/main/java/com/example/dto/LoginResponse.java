package com.example.dto;

public record LoginResponse(
        String username,
        String role,
        String token,
        String refreshToken
) {}
