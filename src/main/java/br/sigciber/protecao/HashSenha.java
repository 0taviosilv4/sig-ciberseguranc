package br.sigciber.protecao;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Armazenamento seguro de senhas: PBKDF2-HMAC-SHA256 com salt aleatório.
 * Formato: iteracoes:saltBase64:hashBase64
 */
public final class HashSenha {

    private static final int ITERACOES = 210_000;
    private static final int TAM_SALT = 16;
    private static final int TAM_HASH_BITS = 256;
    private static final SecureRandom RANDOM = new SecureRandom();

    private HashSenha() { }

    public static String gerar(char[] senha) {
        byte[] salt = new byte[TAM_SALT];
        RANDOM.nextBytes(salt);
        byte[] hash = derivar(senha, salt, ITERACOES);
        return ITERACOES + ":" + Base64.getEncoder().encodeToString(salt)
                + ":" + Base64.getEncoder().encodeToString(hash);
    }

    public static boolean verificar(char[] senha, String armazenado) {
        try {
            String[] p = armazenado.split(":");
            if (p.length != 3) return false;
            int iter = Integer.parseInt(p[0]);
            byte[] salt = Base64.getDecoder().decode(p[1]);
            byte[] esperado = Base64.getDecoder().decode(p[2]);
            byte[] calculado = derivar(senha, salt, iter);
            return MessageDigest.isEqual(esperado, calculado); // tempo constante
        } catch (RuntimeException e) {
            return false;
        }
    }

    private static byte[] derivar(char[] senha, byte[] salt, int iteracoes) {
        PBEKeySpec spec = new PBEKeySpec(senha, salt, iteracoes, TAM_HASH_BITS);
        try {
            return SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).getEncoded();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Algoritmo de hash indisponível", e);
        } finally {
            spec.clearPassword();
        }
    }
}
