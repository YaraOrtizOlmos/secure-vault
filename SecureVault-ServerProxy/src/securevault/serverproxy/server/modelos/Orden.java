package securevault.serverproxy.server.modelos;

import java.time.Instant;

public final class Orden {

    private final int idOrden;
    private final int idSolicitante;
    private final Integer idAutorizador;
    private final Instant fechaRegistro;
    private final Instant fechaEvaluacion;
    private final String folio;
    private final byte[] montoCifrado;
    private final byte[] beneficiarioCifrado;
    private final byte[] descripcionCifrada;
    private final EstadoOrden estado;
    private final byte[] firmaSolicitante;
    private final byte[] firmaAutorizador;

    public Orden(int idOrden,
            int idSolicitante,
            Integer idAutorizador,
            Instant fechaRegistro,
            Instant fechaEvaluacion,
            String folio,
            byte[] montoCifrado,
            byte[] beneficiarioCifrado,
            byte[] descripcionCifrada,
            EstadoOrden estado,
            byte[] firmaSolicitante,
            byte[] firmaAutorizador) {

        this.idOrden = idOrden;
        this.idSolicitante = idSolicitante;
        this.idAutorizador = idAutorizador;
        this.fechaRegistro = fechaRegistro;
        this.fechaEvaluacion = fechaEvaluacion;
        this.folio = folio;
        this.montoCifrado = montoCifrado == null
                ? null : montoCifrado.clone();
        this.beneficiarioCifrado = beneficiarioCifrado == null
                ? null : beneficiarioCifrado.clone();
        this.descripcionCifrada = descripcionCifrada == null
                ? null : descripcionCifrada.clone();
        this.estado = estado;
        this.firmaSolicitante = firmaSolicitante == null
                ? null : firmaSolicitante.clone();
        this.firmaAutorizador = firmaAutorizador == null
                ? null : firmaAutorizador.clone();
    }

    public int getIdOrden() {
        return idOrden;
    }

    public int getIdSolicitante() {
        return idSolicitante;
    }

    public Integer getIdAutorizador() {
        return idAutorizador;
    }

    public Instant getFechaRegistro() {
        return fechaRegistro;
    }

    public Instant getFechaEvaluacion() {
        return fechaEvaluacion;
    }

    public String getFolio() {
        return folio;
    }

    public byte[] getMontoCifrado() {
        return montoCifrado == null
                ? null : montoCifrado.clone();
    }

    public byte[] getBeneficiarioCifrado() {
        return beneficiarioCifrado == null
                ? null : beneficiarioCifrado.clone();
    }

    public byte[] getDescripcionCifrada() {
        return descripcionCifrada == null
                ? null : descripcionCifrada.clone();
    }

    public EstadoOrden getEstado() {
        return estado;
    }

    public byte[] getFirmaSolicitante() {
        return firmaSolicitante == null
                ? null : firmaSolicitante.clone();
    }

    public byte[] getFirmaAutorizador() {
        return firmaAutorizador == null
                ? null : firmaAutorizador.clone();
    }
}