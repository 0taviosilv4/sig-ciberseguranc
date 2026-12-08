package br.sigciber.modelo;

import java.time.LocalDateTime;

/** Incidente de segurança associado a um ativo. */
public record Incidente(int id, int ativoId, String descricao, Severidade severidade,
                        LocalDateTime data, boolean resolvido) {

    public Incidente resolver() {
        return new Incidente(id, ativoId, descricao, severidade, data, true);
    }
}
