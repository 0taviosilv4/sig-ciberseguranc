package br.sigciber;

import br.sigciber.modelo.Severidade;
import br.sigciber.protecao.DetectorForcaBruta;
import br.sigciber.protecao.HashSenha;
import br.sigciber.protecao.Sanitizador;
import br.sigciber.protecao.ValidadorSenha;
import br.sigciber.servico.GestaoRisco;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;

import static org.junit.jupiter.api.Assertions.*;

class ProtecaoTest {

    @Test
    void hashVerificaSenhaCorreta() {
        String h = HashSenha.gerar("S3nha!Forte#2026".toCharArray());
        assertTrue(HashSenha.verificar("S3nha!Forte#2026".toCharArray(), h));
        assertFalse(HashSenha.verificar("outra".toCharArray(), h));
    }

    @Test
    void hashsDiferentesParaMesmaSenha() {
        assertNotEquals(HashSenha.gerar("abc".toCharArray()), HashSenha.gerar("abc".toCharArray()));
    }

    @Test
    void senhaComumEhRejeitada() {
        assertFalse(ValidadorSenha.avaliar("123456").forte());
        assertTrue(ValidadorSenha.avaliar("Cyber#Seguro2026").forte());
    }

    @Test
    void escapaHtml() {
        assertEquals("&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;",
                Sanitizador.escaparHtml("<script>alert(\"x\")</script>"));
    }

    @Test
    void validaEmail() {
        assertTrue(Sanitizador.emailValido("a@b.com"));
        assertFalse(Sanitizador.emailValido("a@b"));
    }

    @Test
    void bloqueiaAposMuitasFalhas() {
        var d = new DetectorForcaBruta(3, Duration.ofMinutes(5), Duration.ofMinutes(15));
        Instant t = Instant.parse("2026-01-01T10:00:00Z");
        assertFalse(d.registrarFalha("ip1", t));
        assertFalse(d.registrarFalha("ip1", t.plusSeconds(10)));
        assertTrue(d.registrarFalha("ip1", t.plusSeconds(20)));
        assertTrue(d.estaBloqueado("ip1", t.plusSeconds(60)));
        assertFalse(d.estaBloqueado("ip1", t.plus(Duration.ofMinutes(16))));
    }

    @Test
    void calculaRisco() {
        var g = new GestaoRisco();
        var a = g.cadastrarAtivo("Servidor Web", "Servidor", Severidade.ALTA);
        var i = g.registrarIncidente(a.id(), "Tentativa de invasão", Severidade.MEDIA);
        assertEquals(6, g.pontuacaoRisco(a.id()));
        g.resolverIncidente(i.id());
        assertEquals(0, g.pontuacaoRisco(a.id()));
    }
}
