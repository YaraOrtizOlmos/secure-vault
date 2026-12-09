package securevault.serverproxy.server.correo;

import java.io.IOException;
import java.io.UnsupportedEncodingException;
import java.util.Arrays;
import javax.mail.Authenticator;
import javax.mail.Message;
import javax.mail.MessagingException;
import javax.mail.PasswordAuthentication;
import javax.mail.Session;
import javax.mail.Transport;
import javax.mail.internet.AddressException;
import javax.mail.internet.InternetAddress;
import javax.mail.internet.MimeMessage;
import securevault.serverproxy.server.modelos.OperacionCodigoVerificacion;

public final class ServicioCorreoJavaMail implements ServicioCorreo {

    private static final int LONGITUD_MAXIMA_CORREO = 254;

    private final ConfiguracionCorreo configuracion;

    public ServicioCorreoJavaMail(ConfiguracionCorreo configuracion) {
        if (configuracion == null) {
            throw new IllegalArgumentException("La configuración de correo es obligatoria.");
        }
        this.configuracion = configuracion;
    }

    @Override
    public void enviarCodigoVerificacion(String destinatario, char[] codigo,
            OperacionCodigoVerificacion operacion) throws IOException {

        Session sesion = crearSesion();
        MimeMessage mensaje = construirMensaje(sesion, destinatario, codigo, operacion);
        try {
            Transport.send(mensaje);
        } catch (MessagingException e) {
            throw new IOException("No se pudo enviar el correo de verificación.", e);
        }
    }

    private Session crearSesion() {
        final String usuario = configuracion.getUsuario();
        return Session.getInstance(configuracion.propiedadesJavaMail(), new Authenticator() {
            @Override
            protected PasswordAuthentication getPasswordAuthentication() {
                char[] copia = configuracion.copiaContrasenia();
                try {
                    return new PasswordAuthentication(usuario, new String(copia));
                } finally {
                    Arrays.fill(copia, '\0');
                }
            }
        });
    }

    MimeMessage construirMensaje(Session sesion, String destinatario, char[] codigo,
            OperacionCodigoVerificacion operacion) throws IOException {

        InternetAddress para = validarDestinatario(destinatario);
        validarCodigo(codigo);
        if (operacion == null) {
            throw new IllegalArgumentException("La operación del código es obligatoria.");
        }

        try {
            MimeMessage mensaje = new MimeMessage(sesion);
            mensaje.setFrom(new InternetAddress(configuracion.getRemitente(),
                    configuracion.getNombreRemitente(), "UTF-8"));
            mensaje.setRecipient(Message.RecipientType.TO, para);
            mensaje.setSubject(PlantillaCorreo.asunto(operacion), "UTF-8");
            mensaje.setText(PlantillaCorreo.cuerpo(operacion, codigo), "UTF-8");
            return mensaje;
        } catch (MessagingException | UnsupportedEncodingException e) {
            throw new IOException("No se pudo construir el correo de verificación.", e);
        }
    }

    static InternetAddress validarDestinatario(String destinatario) {
        if (destinatario == null || destinatario.isEmpty()
                || destinatario.length() > LONGITUD_MAXIMA_CORREO) {
            throw new IllegalArgumentException("El correo del destinatario no es válido.");
        }
        for (int i = 0; i < destinatario.length(); i++) {
            char c = destinatario.charAt(i);
            if (c <= ' ' || c == ',' || c == ';' || c == '<' || c == '>' || c == '"') {
                throw new IllegalArgumentException("El correo del destinatario no es válido.");
            }
        }
        try {
            InternetAddress direccion = new InternetAddress(destinatario, true);
            direccion.validate();
            if (destinatario.indexOf('@') < 1) {
                throw new IllegalArgumentException("El correo del destinatario no es válido.");
            }
            return direccion;
        } catch (AddressException e) {
            throw new IllegalArgumentException("El correo del destinatario no es válido.", e);
        }
    }

    static void validarCodigo(char[] codigo) {
        if (codigo == null || codigo.length != LONGITUD_CODIGO) {
            throw new IllegalArgumentException("El código debe tener " + LONGITUD_CODIGO + " dígitos.");
        }
        for (char c : codigo) {
            if (c < '0' || c > '9') {
                throw new IllegalArgumentException("El código debe tener solo dígitos.");
            }
        }
    }
}
