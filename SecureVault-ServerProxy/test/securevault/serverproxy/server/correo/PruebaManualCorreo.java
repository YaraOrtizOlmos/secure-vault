package securevault.serverproxy.server.correo;

import java.io.IOException;
import java.security.SecureRandom;
import java.util.Arrays;
import securevault.serverproxy.server.modelos.OperacionCodigoVerificacion;

public final class PruebaManualCorreo {

    private PruebaManualCorreo() {
    }

    public static void main(String[] args) {
        if (args.length != 1) {
            System.err.println("Uso: PruebaManualCorreo destinatario@correo");
            System.exit(2);
        }

        ConfiguracionCorreo configuracion = null;
        char[] codigo = new char[ServicioCorreo.LONGITUD_CODIGO];
        try {
            configuracion = ConfiguracionCorreo.cargar();
            SecureRandom azar = new SecureRandom();
            for (int i = 0; i < codigo.length; i++) {
                codigo[i] = (char) ('0' + azar.nextInt(10));
            }
            new ServicioCorreoJavaMail(configuracion).enviarCodigoVerificacion(
                    args[0], codigo, OperacionCodigoVerificacion.INICIO_SESION);
            System.out.println("Correo enviado. Revisa la bandeja del destinatario.");
        } catch (IOException | IllegalArgumentException | IllegalStateException e) {
            System.err.println("Error: " + e.getMessage());
            if (e.getCause() != null) {
                System.err.println("Causa: " + e.getCause().getClass().getSimpleName());
            }
            System.exit(1);
        } finally {
            Arrays.fill(codigo, '\0');
            if (configuracion != null) {
                configuracion.limpiar();
            }
        }
    }
}
