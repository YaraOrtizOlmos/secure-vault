package securevault.serverproxy.server.modelos;

public final class BitacoraSeguridad {

    private final int idBitacora;
    private final int idOrden;
    private final OperacionBitacora operacion;
    private final byte[] hashOperacion;

    public BitacoraSeguridad(int idBitacora,
            int idOrden,
            OperacionBitacora operacion,
            byte[] hashOperacion) {

        this.idBitacora = idBitacora;
        this.idOrden = idOrden;
        this.operacion = operacion;
        this.hashOperacion = hashOperacion == null
                ? null : hashOperacion.clone();
    }

    public int getIdBitacora() {
        return idBitacora;
    }

    public int getIdOrden() {
        return idOrden;
    }

    public OperacionBitacora getOperacion() {
        return operacion;
    }

    public byte[] getHashOperacion() {
        return hashOperacion == null
                ? null : hashOperacion.clone();
    }
}