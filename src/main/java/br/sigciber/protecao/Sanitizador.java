package br.sigciber.protecao;

import java.util.regex.Pattern;

/** Validação e saneamento de entradas, para reduzir riscos como XSS e injeção. */
public final class Sanitizador {

    private static final Pattern EMAIL =
            Pattern.compile("^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$");

    private Sanitizador() { }

    /** Escapa caracteres especiais de HTML (prevenção de XSS na saída). */
    public static String escaparHtml(String entrada) {
        if (entrada == null) return "";
        StringBuilder sb = new StringBuilder(entrada.length() + 16);
        for (char c : entrada.toCharArray()) {
            switch (c) {
                case '&' -> sb.append("&amp;");
                case '<' -> sb.append("&lt;");
                case '>' -> sb.append("&gt;");
                case '"' -> sb.append("&quot;");
                case '\'' -> sb.append("&#x27;");
                default -> sb.append(c);
            }
        }
        return sb.toString();
    }

    /** Remove caracteres de controle (exceto quebra de linha e tab). */
    public static String removerControle(String entrada) {
        if (entrada == null) return "";
        return entrada.replaceAll("[\\p{Cntrl}&&[^\n\t]]", "");
    }

    public static boolean emailValido(String email) {
        return email != null && email.length() <= 254 && EMAIL.matcher(email).matches();
    }
}
