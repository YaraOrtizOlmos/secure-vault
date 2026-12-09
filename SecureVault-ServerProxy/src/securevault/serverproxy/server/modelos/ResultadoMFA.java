package securevault.serverproxy.server.modelos;

public final class ResultadoMFA {

    public enum Codigo {
        MFA_REQUERIDO,
        CODIGO_VERIFICADO,
        CODIGO_REENVIADO,
        VERIFICACION_INVALIDA,
        CODIGO_INVALIDO,
        CODIGO_EXPIRADO,
        LIMITE_INTENTOS_ALCANZADO,
        LIMITE_REENVIOS_ALCANZADO,
        REENVIO_NO_DISPONIBLE,
        ERROR_ENVIO_CODIGO,
        ACCESO_DENEGADO,
        SERVICIO_NO_DISPONIBLE
    }

    private final Codigo codigo;
    private final String idVerificacion;
    private final Integer idUsuario;
    private final Integer idOrden;
    private final OperacionCodigoVerificacion operacion;
    private final int vigenciaSegundos;

    private ResultadoMFA(
            Codigo codigo,
            String idVerificacion,
            Integer idUsuario,
            Integer idOrden,
            OperacionCodigoVerificacion operacion,
            int vigenciaSegundos) {

        this.codigo = codigo;
        this.idVerificacion = idVerificacion;
        this.idUsuario = idUsuario;
        this.idOrden = idOrden;
        this.operacion = operacion;
        this.vigenciaSegundos = vigenciaSegundos;
    }

    public static ResultadoMFA error(Codigo codigo) {
        return new ResultadoMFA(
                codigo, null, null, null, null, 0);
    }

    public static ResultadoMFA codigoEnviado(
            Codigo codigo,
            String idVerificacion,
            int vigenciaSegundos) {

        return new ResultadoMFA(
                codigo,
                idVerificacion,
                null,
                null,
                null,
                vigenciaSegundos);
    }

    public static ResultadoMFA codigoVerificado(
            int idUsuario,
            Integer idOrden,
            OperacionCodigoVerificacion operacion) {

        return new ResultadoMFA(
                Codigo.CODIGO_VERIFICADO,
                null,
                idUsuario,
                idOrden,
                operacion,
                0);
    }

    public Codigo getCodigo() {
        return codigo;
    }

    public String getIdVerificacion() {
        return idVerificacion;
    }

    public Integer getIdUsuario() {
        return idUsuario;
    }

    public Integer getIdOrden() {
        return idOrden;
    }

    public OperacionCodigoVerificacion getOperacion() {
        return operacion;
    }

    public int getVigenciaSegundos() {
        return vigenciaSegundos;
    }
}