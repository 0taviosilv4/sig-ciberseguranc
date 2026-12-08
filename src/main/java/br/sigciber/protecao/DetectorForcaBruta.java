package br.sigciber.protecao;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashMap;
import java.util.Map;

/**
 * Detecção defensiva de tentativas de login em excesso (força bruta).
 * Bloqueia temporariamente uma chave (usuário ou IP) após N falhas dentro de uma janela de tempo.
 */
public class DetectorForcaBruta {

    private final int limiteFalhas;
    private final Duration janela;
    private final Duration bloqueio;
    private final Map<String, Deque<Instant>> falhas = new HashMap<>();
    private final Map<String, Instant> bloqueadoAte = new HashMap<>();

    public DetectorForcaBruta(int limiteFalhas, Duration janela, Duration bloqueio) {
        this.limiteFalhas = limiteFalhas;
        this.janela = janela;
        this.bloqueio = bloqueio;
    }

    public boolean estaBloqueado(String chave, Instant agora) {
        Instant ate = bloqueadoAte.get(chave);
        if (ate == null) return false;
        if (agora.isBefore(ate)) return true;
        bloqueadoAte.remove(chave);
        falhas.remove(chave);
        return false;
    }

    /** Registra uma falha de login. Retorna true se a chave ficou (ou já estava) bloqueada. */
    public boolean registrarFalha(String chave, Instant agora) {
        if (estaBloqueado(chave, agora)) return true;
        Deque<Instant> fila = falhas.computeIfAbsent(chave, k -> new ArrayDeque<>());
        fila.addLast(agora);
        while (!fila.isEmpty() && fila.peekFirst().isBefore(agora.minus(janela))) {
            fila.removeFirst();
        }
        if (fila.size() >= limiteFalhas) {
            bloqueadoAte.put(chave, agora.plus(bloqueio));
            return true;
        }
        return false;
    }

    public void registrarSucesso(String chave) {
        falhas.remove(chave);
        bloqueadoAte.remove(chave);
    }
}
