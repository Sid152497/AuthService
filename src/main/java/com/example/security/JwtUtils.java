package com.example.security;

import io.jsonwebtoken.*;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.security.Key;
import java.time.Instant;
import java.util.*;

/**
 * AuthService JwtUtils:
 *  - createAccessToken (short lived)
 *  - createRefreshToken (longer lived, stored client-side or DB if rotation/blacklist required)
 *  - validate tokens
 *  - refresh access token using a valid refresh token
 *
 * Note: In production consider storing refresh token identifiers (jti) in DB for revocation / rotation.
 */
@Component
public class JwtUtils {

    private final Key key;
    private final long accessTokenMs;
    private final long refreshTokenMs;
    private final String issuer;

    public JwtUtils(
            @Value("${jwt.secret}") String base64Secret,
            @Value("${jwt.access-ms:3600000}") long accessTokenMs,
            @Value("${jwt.refresh-ms:1209600000}") long refreshTokenMs, // default 14 days
            @Value("${jwt.issuer:auth-service}") String issuer
    ) {
        byte[] keyBytes = Base64.getDecoder().decode(base64Secret);
        this.key = Keys.hmacShaKeyFor(keyBytes);
        this.accessTokenMs = accessTokenMs;
        this.refreshTokenMs = refreshTokenMs;
        this.issuer = issuer;
    }

    public String createAccessToken(String username, List<String> roles) {
        long now = System.currentTimeMillis();
        Map<String, Object> claims = new HashMap<>();
        claims.put("roles", roles);

        return Jwts.builder()
                .setClaims(claims)
                .setSubject(username)
                .setIssuer(issuer)
                .setIssuedAt(new Date(now))
                .setExpiration(new Date(now + accessTokenMs))
                .signWith(key, SignatureAlgorithm.HS256)
                .compact();
    }

    /**
     * Refresh token: minimum payload (subject + jti), optionally record jti for rotation/revoke.
     */
    public String createRefreshToken(String username) {
        long now = System.currentTimeMillis();
        String jti = UUID.randomUUID().toString(); // token identifier - useful for revocation/rotation
        return Jwts.builder()
                .setSubject(username)
                .setIssuer(issuer)
                .setId(jti)
                .setIssuedAt(new Date(now))
                .setExpiration(new Date(now + refreshTokenMs))
                .signWith(key, SignatureAlgorithm.HS256)
                .compact();
    }

    public boolean validateAccessToken(String token) {
        try {
            parseClaims(token);
            return true;
        } catch (JwtException | IllegalArgumentException ex) {
            return false;
        }
    }

    public boolean validateRefreshToken(String token) {
        try {
            parseClaims(token);
            // optionally ensure token id (jti) is not revoked
            return true;
        } catch (JwtException | IllegalArgumentException ex) {
            return false;
        }
    }

    public String getUsername(String token) {
        return parseClaims(token).getSubject();
    }

    public List<String> getRoles(String token) {
        Claims claims = parseClaims(token);
        Object rolesObj = claims.get("roles");
        if (rolesObj instanceof Collection<?> coll) {
            return coll.stream().map(Object::toString).toList();
        }
        return List.of();
    }

    private Claims parseClaims(String token) {
        return Jwts.parserBuilder().setSigningKey(key).build().parseClaimsJws(token).getBody();
    }

    /**
     * Create new access token from a valid refresh token
     * Note: do NOT accept expired refresh tokens; validate expiration before calling.
     */
    public String refreshAccessToken(String refreshToken, List<String> roles) {
        // validate refresh token first
        if (!validateRefreshToken(refreshToken)) {
            throw new JwtException("Invalid refresh token");
        }
        String username = getUsername(refreshToken);
        return createAccessToken(username, roles);
    }
}
