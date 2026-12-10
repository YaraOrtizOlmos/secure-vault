package securevault.serverproxy.server.correo;

import java.io.IOException;
import java.util.Arrays;
import securevault.serverproxy.server.modelos.OperacionCodigoVerificacion;

public final class ServicioCorreoMemoria implements ServicioCorreo {

    private String ultimoDestinatario;
    private char[] ultimoCodigo;
    private OperacionCodigoVerificacion ultimaOperacion;
    private int envios;
    private boolean fallar;

    public void simularFallo(boolean fallar) {
        this.fallar = fallar;
    }

    @Override
    public void enviarCodigoVerificacion(String destinatario, char[] codigo,
            OperacionCodigoVerificacion operacion) throws IOException {

        ServicioCorreoJavaMail.validarDestinatario(destinatario);
        ServicioCorreoJavaMail.validarCodigo(codigo);

        if (operacion == null) {
            throw new IllegalArgumentException(
                    "La operación del código es obligatoria.");
        }

        if (fallar) {
            throw new IOException("Fallo simulado del envío de correo.");
        }

        limpiarCodigo();

        ultimoDestinatario = destinatario;
        ultimoCodigo = codigo.clone();
        ultimaOperacion = operacion;
        envios++;
    }

    public String getUltimoDestinatario() {
        return ultimoDestinatario;
    }

    public char[] getUltimoCodigo() {
        return ultimoCodigo == null ? null : ultimoCodigo.clone();
    }

    public OperacionCodigoVerificacion getUltimaOperacion() {
        return ultimaOperacion;
    }

    public int getEnvios() {
        return envios;
    }

    public void limpiarCodigo() {
        if (ultimoCodigo != null) {
            Arrays.fill(ultimoCodigo, '\0');
            ultimoCodigo = null;
        }
    }
}