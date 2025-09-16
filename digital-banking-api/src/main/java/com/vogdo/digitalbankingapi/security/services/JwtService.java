package com.vogdo.digitalbankingapi.security.services;

import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import java.util.Date;

@Service
public class JwtService {

    // Votre clé secrète. Mettez-la dans application.properties dans un vrai projet.
    private static final String SECRET_KEY = "votre_super_secret_pour_le_token_jwt_a_changer_absolument";

    public String generateToken(UserDetails userDetails) {
        // Pour cet exemple, nous n'incluons pas les rôles, mais vous pourriez les ajouter.
        return JWT.create()
                .withSubject(userDetails.getUsername())
                .withIssuedAt(new Date(System.currentTimeMillis()))
                .withExpiresAt(new Date(System.currentTimeMillis() + 1000 * 60 * 60 * 10)) // 10 heures de validité
                .sign(Algorithm.HMAC256(SECRET_KEY));
    }
}