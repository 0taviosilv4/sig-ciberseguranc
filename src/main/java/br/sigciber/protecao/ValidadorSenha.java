package br.sigciber.protecao;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/** Avalia a força de uma senha segundo regras básicas de boas práticas. */
public final class ValidadorSenha {

    private static final Set<String> COMUNS = Set.of(
            "123456", "12345678", "123456789", "password", "senha", "senha123",
            "qwerty", "abc123", "admin", "admin123", "111111", "iloveyou", "letmein");

    public record Resultado(int pontuacao, List<String> problemas) {
        public boolean forte() { return problemas.isEmpty(); }
        public String classificacao() {
            return switch (pontuacao) {
                case 0, 1 -> "MUITO FRACA";
                case 2 -> "FRACA";
                case 3 -> "MÉDIA";
                case 4 -> "BOA";
                default -> "FORTE";
            };
        }
    }

    private ValidadorSenha() { }

    public static Resultado avaliar(String senha) {
        List<String> problemas = new ArrayList<>();
        int pontos = 0;

        if (senha == null || senha.isEmpty()) {
            return new Resultado(0, List.of("Senha vazia."));
        }
        if (COMUNS.contains(senha.toLowerCase(Locale.ROOT))) {
            return new Resultado(0, List.of("Senha muito comum, esta está em listas de ataque."));
        }

        if (senha.length() >= 12) pontos++; else problemas.add("Use pelo menos 12 caracteres.");
        if (senha.chars().anyMatch(Character::isUpperCase)) pontos++; else problemas.add("Inclua letra maiúscula.");
        if (senha.chars().anyMatch(Character::isLowerCase)) pontos++; else problemas.add("Inclua letra minúscula.");
        if (senha.chars().anyMatch(Character::isDigit)) pontos++; else problemas.add("Inclua número.");
        if (senha.chars().anyMatch(c -> !Character.isLetterOrDigit(c))) pontos++; else problemas.add("Inclua símbolo.");

        if (senha.matches("(?s).*(.)\\1{2,}.*")) {
            problemas.add("Evite repetir o mesmo caractere 3 vezes seguidas.");
            pontos = Math.max(0, pontos - 1);
        }
        return new Resultado(pontos, problemas);
    }
}
