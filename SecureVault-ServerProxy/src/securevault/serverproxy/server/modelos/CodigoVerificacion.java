package securevault.serverproxy.server.modelos;

import java.time.Instant;

public final class CodigoVerificacion {

    private final int idCodigo;
    private final int idUsuario;
    private final Integer idOrden;
    private final OperacionCodigoVerificacion operacion;
    private final byte[] codigoHash;
    private final Instant fechaGeneracion;
    private final Instant fechaExpiracion;
    private final int intentos;
    private final EstadoCodigoVerificacion estado;

    public CodigoVerificacion(int idCodigo,
            int idUsuario,
            Integer idOrden,
            OperacionCodigoVerificacion operacion,
            byte[] codigoHash,
            Instant fechaGeneracion,
            Instant fechaExpiracion,
            int intentos,
            EstadoCodigoVerificacion estado) {

        this.idCodigo = idCodigo;
        this.idUsuario = idUsuario;
        this.idOrden = idOrden;
        this.operacion = operacion;
        this.codigoHash = codigoHash == null ? null : codigoHash.clone();
        this.fechaGeneracion = fechaGeneracion;
        this.fechaExpiracion = fechaExpiracion;
        this.intentos = intentos;
        this.estado = estado;
    }

    public int getIdCodigo() {
        return idCodigo;
    }

    public int getIdUsuario() {
        return idUsuario;
    }

    public Integer getIdOrden() {
        return idOrden;
    }

    public OperacionCodigoVerificacion getOperacion() {
        return operacion;
    }

    public byte[] getCodigoHash() {
        return codigoHash == null ? null : codigoHash.clone();
    }

    public Instant getFechaGeneracion() {
        return fechaGeneracion;
    }

    public Instant getFechaExpiracion() {
        return fechaExpiracion;
    }

    public int getIntentos() {
        return intentos;
    }

    public EstadoCodigoVerificacion getEstado() {
        return estado;
    }
}