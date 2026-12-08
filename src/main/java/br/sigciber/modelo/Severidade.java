package br.sigciber.modelo;

/** Nível de severidade/criticidade, usado no cálculo de risco. */
public enum Severidade {
    BAIXA(1), MEDIA(2), ALTA(3), CRITICA(4);

    private final int peso;

    Severidade(int peso) { this.peso = peso; }

    public int peso() { return peso; }
}
