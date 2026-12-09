package securevault.serverproxy.server.correo;

import java.io.IOException;
import securevault.serverproxy.server.modelos.OperacionCodigoVerificacion;

public interface ServicioCorreo {

    int VIGENCIA_MINUTOS = 3;

    int LONGITUD_CODIGO = 6;

    void enviarCodigoVerificacion(String destinatario, char[] codigo,
            OperacionCodigoVerificacion operacion) throws IOException;
}
