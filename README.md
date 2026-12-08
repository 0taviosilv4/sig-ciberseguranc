# SIG Cibersegurança

Sistema de Informação e Gestão de **Cibersegurança** em Java 17, com foco em **proteção** (uso defensivo).

## Funcionalidades

| Módulo | O que faz |
|---|---|
| `GestaoRisco` | Cadastro de ativos, registro/resolução de incidentes e cálculo de risco |
| `HashSenha` | Armazenamento seguro de senhas com PBKDF2-HMAC-SHA256 + salt aleatório |
| `ValidadorSenha` | Avalia força de senha e bloqueia senhas comuns |
| `Sanitizador` | Escape de HTML (anti-XSS), remoção de caracteres de controle, validação de e-mail |
| `DetectorForcaBruta` | Bloqueio temporário após várias falhas de login numa janela de tempo |

**Cálculo de risco:** `risco = peso(criticidade do ativo) x soma(peso da severidade dos incidentes em aberto)`

| Pontuação | Nível |
|---|---|
| 0 | Sem risco |
| 1 a 4 | Baixo |
| 5 a 12 | Médio |
| 13 a 24 | Alto |
| acima de 24 | Crítico |

## Como executar

```bash
mvn test                      # roda os testes
mvn package                   # gera o JAR
java -jar target/sig-ciberseguranca-1.0.0.jar
```

Sem Maven:

```bash
mkdir out && javac -d out $(find src/main -name "*.java")
java -cp out br.sigciber.Main
```

## Estrutura

```
src/main/java/br/sigciber/
├── Main.java
├── modelo/      (Ativo, Incidente, Severidade)
├── servico/     (GestaoRisco)
└── protecao/    (HashSenha, ValidadorSenha, Sanitizador, DetectorForcaBruta)
src/test/java/br/sigciber/ProtecaoTest.java
```

## Próximos passos

- Persistência em banco de dados (JDBC / SQLite)
- API REST (Spring Boot)
- Autenticação com 2FA (TOTP)
- Log de auditoria e exportação de relatórios em PDF

## Licença

MIT
