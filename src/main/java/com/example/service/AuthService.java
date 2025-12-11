package com.example.service;

import com.example.dto.LoginRequest;
import com.example.dto.LoginResponse;
import com.example.dto.RefreshRequest;
import com.example.dto.RefreshResponse;
import com.example.dto.RegisterRequest;
import com.example.entity.User;
import com.example.repository.UserRepository;
import com.example.security.JwtUtils;
import lombok.RequiredArgsConstructor;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
@RequiredArgsConstructor
public class AuthService {

    private final AuthenticationManager authManager;
    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtUtils jwtUtils;

    // ------------------------------------------------------------------------------
    // REGISTER
    // ------------------------------------------------------------------------------
    public String register(RegisterRequest req) {

        if (userRepository.findByUsername(req.username()).isPresent()) {
            throw new RuntimeException("Username already exists");
        }

        String role = req.role().toUpperCase();
        if (!role.startsWith("ROLE_")) {
            role = "ROLE_" + role;
        }

        User user = new User();
        user.setUsername(req.username());
        user.setPassword(passwordEncoder.encode(req.password()));
        user.setRole(role);

        userRepository.save(user);
        return "Registered successfully";
    }

    // ------------------------------------------------------------------------------
    // LOGIN
    // ------------------------------------------------------------------------------
    public LoginResponse login(LoginRequest req) {

        Authentication authentication = authManager.authenticate(
                new UsernamePasswordAuthenticationToken(req.username(), req.password())
        );

        UserDetails userDetails = (UserDetails) authentication.getPrincipal();
        String username = userDetails.getUsername();
        String role = userDetails.getAuthorities().iterator().next().getAuthority();

        // JWT Creation (single role)
        String token = jwtUtils.createAccessToken(username, java.util.List.of(role));
        String refreshToken = jwtUtils.createRefreshToken(username);

        // NEW RESPONSE FORMAT
        return new LoginResponse(
                username,
                role,
                token,
                refreshToken
        );
    }

    // ------------------------------------------------------------------------------
    // REFRESH TOKEN
    // ------------------------------------------------------------------------------
    public RefreshResponse refresh(RefreshRequest req) {

        if (!jwtUtils.validateRefreshToken(req.refreshToken())) {
            throw new RuntimeException("Invalid refresh token");
        }

        String username = jwtUtils.getUsername(req.refreshToken());

        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new RuntimeException("User not found"));

        String role = user.getRole();

        String newAccessToken = jwtUtils.createAccessToken(
                username,
                java.util.List.of(role)
        );

        return new RefreshResponse(username, java.util.List.of(role), newAccessToken);
    }
}
