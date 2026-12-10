package securevault.serverproxy.server.modelos;

import securevault.serverproxy.comunicacion.CodigosRespuesta;

public final class ResultadoMFA {

    private final String codigo;
    private final String idVerificacion;
    private final Integer idUsuario;
    private final Integer idOrden;
    private final OperacionCodigoVerificacion operacion;
    private final int vigenciaSegundos;

    private ResultadoMFA(
            String codigo,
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

    public static ResultadoMFA error(String codigo) {
        return new ResultadoMFA(
                codigo, null, null, null, null, 0);
    }

    public static ResultadoMFA codigoEnviado(
            String codigo,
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
                CodigosRespuesta.CODIGO_VERIFICADO,
                null,
                idUsuario,
                idOrden,
                operacion,
                0);
    }

    public String getCodigo() {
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