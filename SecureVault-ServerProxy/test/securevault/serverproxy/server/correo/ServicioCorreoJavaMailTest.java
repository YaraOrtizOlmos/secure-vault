package securevault.serverproxy.server.correo;

import java.io.IOException;
import java.util.Properties;
import javax.mail.Message;
import javax.mail.Session;
import javax.mail.internet.InternetAddress;
import javax.mail.internet.MimeMessage;
import org.junit.Before;
import org.junit.Test;
import securevault.serverproxy.server.modelos.OperacionCodigoVerificacion;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class ServicioCorreoJavaMailTest {

    private static final char[] CODIGO = "048271".toCharArray();

    private ServicioCorreoJavaMail servicio;
    private Session sesion;

    @Before
    public void preparar() throws Exception {
        Properties p = new Properties();
        p.setProperty("smtp.host", "smtp.ejemplo.invalid");
        p.setProperty("smtp.puerto", "587");
        p.setProperty("smtp.remitente", "remitente@ejemplo.invalid");
        servicio = new ServicioCorreoJavaMail(ConfiguracionCorreo.desdePropiedades(
                p, "usuario-prueba", "contrasenia-de-prueba"));
        sesion = Session.getInstance(new Properties());
    }

    private void rechaza(String destinatario, char[] codigo, OperacionCodigoVerificacion op) throws Exception {
        try {
            servicio.construirMensaje(sesion, destinatario, codigo, op);
            fail("Debía lanzar IOException");
        } catch (IllegalArgumentException esperado) {
        }
    }

    @Test
    public void construyeElMensajeConRemitenteDestinatarioYCodigo() throws Exception {
        MimeMessage m = servicio.construirMensaje(sesion, "usuario@ejemplo.invalid", CODIGO,
                OperacionCodigoVerificacion.INICIO_SESION);

        assertEquals("usuario@ejemplo.invalid",
                ((InternetAddress) m.getRecipients(Message.RecipientType.TO)[0]).getAddress());
        assertEquals(1, m.getRecipients(Message.RecipientType.TO).length);
        assertEquals("remitente@ejemplo.invalid",
                ((InternetAddress) m.getFrom()[0]).getAddress());
        String cuerpo = (String) m.getContent();
        assertTrue(cuerpo.contains("048271"));
        assertTrue(cuerpo.contains("3 minutos"));
        assertTrue(m.getSubject().contains("iniciar sesión"));
    }

    @Test
    public void elAsuntoDependeDeLaOperacion() throws Exception {
        MimeMessage aprobar = servicio.construirMensaje(sesion, "u@ejemplo.invalid", CODIGO,
                OperacionCodigoVerificacion.APROBAR_ORDEN);
        MimeMessage rechazar = servicio.construirMensaje(sesion, "u@ejemplo.invalid", CODIGO,
                OperacionCodigoVerificacion.RECHAZAR_ORDEN);
        assertTrue(aprobar.getSubject().contains("aprobar"));
        assertTrue(rechazar.getSubject().contains("rechazar"));
    }

    @Test
    public void elCuerpoNoIncluyeDatosDeLaOrden() throws Exception {
        MimeMessage m = servicio.construirMensaje(sesion, "u@ejemplo.invalid", CODIGO,
                OperacionCodigoVerificacion.APROBAR_ORDEN);
        String cuerpo = (String) m.getContent();
        assertFalse(cuerpo.toLowerCase().contains("monto"));
        assertFalse(cuerpo.toLowerCase().contains("beneficiario"));
    }

    @Test
    public void rechazaDestinatariosInvalidosOMaliciosos() throws Exception {
        String[] malos = {null, "", "sin-arroba", "@ejemplo.invalid",
            "a@b.invalid\r\nBcc: otro@ejemplo.invalid", "a@b.invalid,c@d.invalid",
            "a b@ejemplo.invalid", "<a@b.invalid>", "a@b.invalid;c@d.invalid"};
        for (String malo : malos) {
            rechaza(malo, CODIGO, OperacionCodigoVerificacion.INICIO_SESION);
        }
    }

    @Test
    public void rechazaCodigosInvalidos() throws Exception {
        char[][] malos = {null, new char[0], "12345".toCharArray(), "1234567".toCharArray(),
            "12a456".toCharArray(), "12 456".toCharArray()};
        for (char[] malo : malos) {
            rechaza("u@ejemplo.invalid", malo, OperacionCodigoVerificacion.INICIO_SESION);
        }
    }

    @Test
    public void rechazaOperacionNula() throws Exception {
        rechaza("u@ejemplo.invalid", CODIGO, null);
    }

    @Test
    public void noModificaElCodigoRecibido() throws Exception {
        char[] codigo = "048271".toCharArray();
        servicio.construirMensaje(sesion, "u@ejemplo.invalid", codigo,
                OperacionCodigoVerificacion.INICIO_SESION);
        assertEquals("048271", new String(codigo));
    }

    @Test
    public void unSmtpInalcanzableProduceIOException() {
        try {
            servicio.enviarCodigoVerificacion("u@ejemplo.invalid", CODIGO,
                    OperacionCodigoVerificacion.INICIO_SESION);
            fail("Debía fallar porque el servidor SMTP no existe");
        } catch (IOException esperado) {
            assertFalse(esperado.getMessage().contains("048271"));
            assertFalse(esperado.getMessage().contains("contrasenia-de-prueba"));
        }
    }
}
