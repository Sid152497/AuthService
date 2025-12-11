package com.example.dto;

import java.util.List;

public record RefreshResponse(String username, List<String> roles, String accessToken) {}
