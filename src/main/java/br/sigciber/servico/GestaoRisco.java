package br.sigciber.servico;

import br.sigciber.modelo.Ativo;
import br.sigciber.modelo.Incidente;
import br.sigciber.modelo.Severidade;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.NoSuchElementException;

/**
 * Gestão de ativos e incidentes de segurança.
 * Risco do ativo = peso da criticidade x soma dos pesos dos incidentes em aberto.
 */
public class GestaoRisco {

    private final List<Ativo> ativos = new ArrayList<>();
    private final List<Incidente> incidentes = new ArrayList<>();
    private int proximoAtivo = 1;
    private int proximoIncidente = 1;

    public Ativo cadastrarAtivo(String nome, String tipo, Severidade criticidade) {
        if (nome == null || nome.isBlank()) {
            throw new IllegalArgumentException("Nome do ativo é obrigatório.");
        }
        Ativo a = new Ativo(proximoAtivo++, nome.trim(), tipo == null ? "Outro" : tipo.trim(), criticidade);
        ativos.add(a);
        return a;
    }

    public Incidente registrarIncidente(int ativoId, String descricao, Severidade severidade) {
        buscarAtivo(ativoId);
        if (descricao == null || descricao.isBlank()) {
            throw new IllegalArgumentException("Descrição do incidente é obrigatória.");
        }
        Incidente i = new Incidente(proximoIncidente++, ativoId, descricao.trim(), severidade,
                LocalDateTime.now(), false);
        incidentes.add(i);
        return i;
    }

    public void resolverIncidente(int incidenteId) {
        for (int k = 0; k < incidentes.size(); k++) {
            if (incidentes.get(k).id() == incidenteId) {
                incidentes.set(k, incidentes.get(k).resolver());
                return;
            }
        }
        throw new NoSuchElementException("Incidente não encontrado: " + incidenteId);
    }

    public Ativo buscarAtivo(int id) {
        return ativos.stream().filter(a -> a.id() == id).findFirst()
                .orElseThrow(() -> new NoSuchElementException("Ativo não encontrado: " + id));
    }

    public int pontuacaoRisco(int ativoId) {
        Ativo a = buscarAtivo(ativoId);
        int soma = incidentes.stream()
                .filter(i -> i.ativoId() == ativoId && !i.resolvido())
                .mapToInt(i -> i.severidade().peso())
                .sum();
        return a.criticidade().peso() * soma;
    }

    public static String nivelRisco(int pontuacao) {
        if (pontuacao == 0) return "SEM RISCO";
        if (pontuacao <= 4) return "BAIXO";
        if (pontuacao <= 12) return "MÉDIO";
        if (pontuacao <= 24) return "ALTO";
        return "CRÍTICO";
    }

    public List<Ativo> ativos() { return List.copyOf(ativos); }

    public List<Incidente> incidentes() { return List.copyOf(incidentes); }

    public String relatorio() {
        if (ativos.isEmpty()) return "Nenhum ativo cadastrado.";
        StringBuilder sb = new StringBuilder("=== RELATÓRIO DE RISCO ===\n");
        for (Ativo a : ativos) {
            int p = pontuacaoRisco(a.id());
            sb.append(String.format("[%d] %-20s %-12s criticidade=%-8s risco=%3d (%s)%n",
                    a.id(), a.nome(), a.tipo(), a.criticidade(), p, nivelRisco(p)));
        }
        return sb.toString();
    }
}
