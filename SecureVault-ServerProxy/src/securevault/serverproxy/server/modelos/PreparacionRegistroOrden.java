package securevault.serverproxy.server.modelos;

import java.time.Instant;

public final class PreparacionRegistroOrden {

    private final int idSolicitante;
    private final String folio;
    private final Instant fechaRegistro;
    private final Instant fechaExpiracion;

    public PreparacionRegistroOrden(
            int idSolicitante,
            String folio,
            Instant fechaRegistro,
            Instant fechaExpiracion) {

        this.idSolicitante = idSolicitante;
        this.folio = folio;
        this.fechaRegistro = fechaRegistro;
        this.fechaExpiracion = fechaExpiracion;
    }

    public int getIdSolicitante() {
        return idSolicitante;
    }

    public String getFolio() {
        return folio;
    }

    public Instant getFechaRegistro() {
        return fechaRegistro;
    }

    public boolean haExpirado(Instant fechaActual) {
        return !fechaActual.isBefore(fechaExpiracion);
    }
}