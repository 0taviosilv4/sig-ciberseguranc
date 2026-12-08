package br.sigciber;

import br.sigciber.modelo.Severidade;
import br.sigciber.protecao.HashSenha;
import br.sigciber.protecao.ValidadorSenha;
import br.sigciber.servico.GestaoRisco;

import java.util.Scanner;

/** Interface de console do SIG Cibersegurança. */
public class Main {

    public static void main(String[] args) {
        GestaoRisco gestao = new GestaoRisco();
        Scanner in = new Scanner(System.in);

        while (true) {
            System.out.println("""

                    ===== SIG CIBERSEGURANÇA =====
                    1) Cadastrar ativo
                    2) Registrar incidente
                    3) Resolver incidente
                    4) Relatório de risco
                    5) Avaliar força de senha
                    0) Sair""");
            System.out.print("Opção: ");
            if (!in.hasNextLine()) return;
            String op = in.nextLine().trim();
            try {
                switch (op) {
                    case "1" -> {
                        System.out.print("Nome: "); String nome = in.nextLine();
                        System.out.print("Tipo (Servidor/Banco/Aplicação...): "); String tipo = in.nextLine();
                        Severidade c = lerSeveridade(in, "Criticidade");
                        System.out.println("Ativo cadastrado: " + gestao.cadastrarAtivo(nome, tipo, c));
                    }
                    case "2" -> {
                        System.out.print("ID do ativo: "); int id = Integer.parseInt(in.nextLine().trim());
                        System.out.print("Descrição: "); String d = in.nextLine();
                        Severidade s = lerSeveridade(in, "Severidade");
                        System.out.println("Incidente registrado: " + gestao.registrarIncidente(id, d, s));
                    }
                    case "3" -> {
                        System.out.print("ID do incidente: ");
                        gestao.resolverIncidente(Integer.parseInt(in.nextLine().trim()));
                        System.out.println("Incidente resolvido.");
                    }
                    case "4" -> System.out.println(gestao.relatorio());
                    case "5" -> {
                        System.out.print("Senha a avaliar: ");
                        String senha = in.nextLine();
                        var r = ValidadorSenha.avaliar(senha);
                        System.out.println("Força: " + r.classificacao() + " (" + r.pontuacao() + "/5)");
                        r.problemas().forEach(p -> System.out.println(" - " + p));
                        System.out.println("Hash seguro (PBKDF2): " + HashSenha.gerar(senha.toCharArray()));
                    }
                    case "0" -> { System.out.println("Até logo!"); return; }
                    default -> System.out.println("Opção inválida.");
                }
            } catch (RuntimeException e) {
                System.out.println("Erro: " + e.getMessage());
            }
        }
    }

    private static Severidade lerSeveridade(Scanner in, String rotulo) {
        System.out.print(rotulo + " (BAIXA/MEDIA/ALTA/CRITICA): ");
        return Severidade.valueOf(in.nextLine().trim().toUpperCase());
    }
}
