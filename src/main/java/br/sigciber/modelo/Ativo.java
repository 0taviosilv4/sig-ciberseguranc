package br.sigciber.modelo;

/** Ativo de informação a ser protegido (servidor, banco de dados, aplicação, etc.). */
public record Ativo(int id, String nome, String tipo, Severidade criticidade) { }
