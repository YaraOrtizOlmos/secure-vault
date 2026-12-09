package securevault.serverproxy.server.correo;

import java.util.Arrays;
import java.util.Properties;
import org.junit.Test;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class ConfiguracionCorreoTest {

    private static final String USUARIO = "usuario-prueba";
    private static final String CONTRASENIA = "contrasenia-de-prueba";

    private static Properties propiedadesValidas() {
        Properties p = new Properties();
        p.setProperty("smtp.host", "smtp.ejemplo.invalid");
        p.setProperty("smtp.puerto", "587");
        p.setProperty("smtp.remitente", "remitente@ejemplo.invalid");
        return p;
    }

    private static ConfiguracionCorreo valida() {
        return ConfiguracionCorreo.desdePropiedades(propiedadesValidas(), USUARIO, CONTRASENIA);
    }

    private static void esperaError(Properties p, String usuario, String contrasenia) {
        try {
            ConfiguracionCorreo.desdePropiedades(p, usuario, contrasenia);
            fail("Debía lanzar IllegalStateException");
        } catch (IllegalStateException esperado) {
        }
    }

    @Test
    public void cargaConfiguracionValidaConValoresPorDefecto() throws Exception {
        ConfiguracionCorreo c = valida();
        assertEquals("smtp.ejemplo.invalid", c.getHost());
        assertEquals(587, c.getPuerto());
        assertEquals(USUARIO, c.getUsuario());
        assertEquals(ConfiguracionCorreo.Seguridad.STARTTLS, c.getSeguridad());
        assertEquals("SecureVault", c.getNombreRemitente());
    }

    @Test
    public void lasCredencialesSalenSoloDelEntorno() throws Exception {
        Properties p = propiedadesValidas();
        p.setProperty("smtp.usuario", "usuario-del-archivo");
        p.setProperty("smtp.contrasenia", "contrasenia-del-archivo");
        ConfiguracionCorreo c = ConfiguracionCorreo.desdePropiedades(p, USUARIO, CONTRASENIA);
        assertEquals(USUARIO, c.getUsuario());
        assertArrayEquals(CONTRASENIA.toCharArray(), c.copiaContrasenia());
    }

    @Test
    public void exigeUsuarioYContraseniaEnElEntorno() {
        Properties p = propiedadesValidas();
        p.setProperty("smtp.usuario", "usuario-del-archivo");
        p.setProperty("smtp.contrasenia", "contrasenia-del-archivo");
        esperaError(p, null, CONTRASENIA);
        esperaError(p, "  ", CONTRASENIA);
        esperaError(p, USUARIO, null);
        esperaError(p, USUARIO, "");
    }

    @Test
    public void rechazaPropiedadesFaltantesOPuertoInvalido() {
        for (String clave : new String[]{"smtp.host", "smtp.puerto", "smtp.remitente"}) {
            Properties p = propiedadesValidas();
            p.remove(clave);
            esperaError(p, USUARIO, CONTRASENIA);
        }
        for (String puerto : new String[]{"abc", "0", "70000", "-1"}) {
            Properties p = propiedadesValidas();
            p.setProperty("smtp.puerto", puerto);
            esperaError(p, USUARIO, CONTRASENIA);
        }
    }

    @Test
    public void rechazaSeguridadDesconocida() {
        Properties p = propiedadesValidas();
        p.setProperty("smtp.seguridad", "NINGUNA");
        esperaError(p, USUARIO, CONTRASENIA);
    }

    @Test
    public void starttlsEsObligatorioConVerificacionDeIdentidadYTimeouts() throws Exception {
        Properties j = valida().propiedadesJavaMail();
        assertEquals("true", j.getProperty("mail.smtp.starttls.enable"));
        assertEquals("true", j.getProperty("mail.smtp.starttls.required"));
        assertEquals("true", j.getProperty("mail.smtp.ssl.checkserveridentity"));
        assertEquals("TLSv1.2", j.getProperty("mail.smtp.ssl.protocols"));
        assertEquals("true", j.getProperty("mail.smtp.auth"));
        assertTrue(Integer.parseInt(j.getProperty("mail.smtp.connectiontimeout")) > 0);
        assertTrue(Integer.parseInt(j.getProperty("mail.smtp.timeout")) > 0);
        assertNull(j.getProperty("mail.smtp.ssl.enable"));
    }

    @Test
    public void modoSslActivaSslYNoStarttls() throws Exception {
        Properties p = propiedadesValidas();
        p.setProperty("smtp.seguridad", "ssl");
        Properties j = ConfiguracionCorreo.desdePropiedades(p, USUARIO, CONTRASENIA)
                .propiedadesJavaMail();
        assertEquals("true", j.getProperty("mail.smtp.ssl.enable"));
        assertEquals("true", j.getProperty("mail.smtp.ssl.checkserveridentity"));
        assertNull(j.getProperty("mail.smtp.starttls.enable"));
    }

    @Test
    public void toStringNoExponeCredenciales() throws Exception {
        String texto = valida().toString();
        assertFalse(texto.contains(CONTRASENIA));
        assertFalse(texto.contains(USUARIO));
    }

    @Test
    public void limpiarBorraLaContraseniaDeMemoria() throws Exception {
        ConfiguracionCorreo c = valida();
        c.limpiar();
        char[] ceros = new char[CONTRASENIA.length()];
        Arrays.fill(ceros, '\0');
        assertArrayEquals(ceros, c.copiaContrasenia());
    }
}
