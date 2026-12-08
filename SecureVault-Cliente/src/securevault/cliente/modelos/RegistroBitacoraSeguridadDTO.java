package securevault.cliente.modelos;

/**
 *
 * @author sebas
 */
public class RegistroBitacoraSeguridadDTO {
    
    private int idBitacora;
    private String fecha;
    private String usuario;
    private String operacion;
    private String detalle;
    private String estado;
    private byte[] hashOperacion;
    private int idOrden;
    private String folio;

    public RegistroBitacoraSeguridadDTO() {}

    public RegistroBitacoraSeguridadDTO(int idBitacora, String fecha, String usuario,
            String operacion, String detalle, String estado) {
        this.idBitacora = idBitacora;
        this.fecha = fecha;
        this.usuario = usuario;
        this.operacion = operacion;
        this.detalle = detalle;
        this.estado = estado;
    }

    public int getIdBitacora() { return idBitacora; }
    public void setIdBitacora(int idBitacora) { this.idBitacora = idBitacora; }

    public String getFecha() { return fecha; }
    public void setFecha(String fecha) { this.fecha = fecha; }

    public String getUsuario() { return usuario; }
    public void setUsuario(String usuario) { this.usuario = usuario; }

    public String getOperacion() { return operacion; }
    public void setOperacion(String operacion) { this.operacion = operacion; }

    public String getDetalle() { return detalle; }
    public void setDetalle(String detalle) { this.detalle = detalle; }

    public String getEstado() { return estado; }
    public void setEstado(String estado) { this.estado = estado; }

    public byte[] getHashOperacion() { return hashOperacion; }
    public void setHashOperacion(byte[] hashOperacion) { this.hashOperacion = hashOperacion; }
    
    public int getIdOrden() { return idOrden; }
    public void setIdOrden(int idOrden) { this.idOrden = idOrden; }

    public String getFolio() { return folio; }
    public void setFolio(String folio) { this.folio = folio; }
}
