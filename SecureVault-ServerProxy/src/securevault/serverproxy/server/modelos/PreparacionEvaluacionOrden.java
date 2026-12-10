package securevault.serverproxy.server.modelos;

import java.time.Instant;

public final class PreparacionEvaluacionOrden {

    private final String idPreparacion;
    private final int idAutorizador;
    private final int idOrden;
    private final String folio;
    private final byte[] hashOrdenCanonica;
    private final byte[] firmaSolicitante;
    private final EstadoOrden decision;
    private final Instant fechaEvaluacion;
    private final Instant fechaExpiracion;

    public PreparacionEvaluacionOrden(
            String idPreparacion,
            int idAutorizador,
            int idOrden,
            String folio,
            byte[] hashOrdenCanonica,
            byte[] firmaSolicitante,
            EstadoOrden decision,
            Instant fechaEvaluacion,
            Instant fechaExpiracion) {

        this.idPreparacion = idPreparacion;
        this.idAutorizador = idAutorizador;
        this.idOrden = idOrden;
        this.folio = folio;
        this.hashOrdenCanonica = hashOrdenCanonica.clone();
        this.firmaSolicitante = firmaSolicitante.clone();
        this.decision = decision;
        this.fechaEvaluacion = fechaEvaluacion;
        this.fechaExpiracion = fechaExpiracion;
    }

    public String getIdPreparacion() {
        return idPreparacion;
    }

    public int getIdAutorizador() {
        return idAutorizador;
    }

    public int getIdOrden() {
        return idOrden;
    }

    public String getFolio() {
        return folio;
    }

    public byte[] getHashOrdenCanonica() {
        return hashOrdenCanonica.clone();
    }

    public byte[] getFirmaSolicitante() {
        return firmaSolicitante.clone();
    }

    public EstadoOrden getDecision() {
        return decision;
    }

    public Instant getFechaEvaluacion() {
        return fechaEvaluacion;
    }

    public boolean haExpirado(Instant fechaActual) {
        return !fechaActual.isBefore(fechaExpiracion);
    }
}