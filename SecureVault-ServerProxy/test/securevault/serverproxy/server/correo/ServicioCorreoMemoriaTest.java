package securevault.serverproxy.server.correo;

import java.io.IOException;
import java.io.IOException;
import org.junit.Test;
import securevault.serverproxy.server.modelos.OperacionCodigoVerificacion;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.fail;

public class ServicioCorreoMemoriaTest {

    @Test
    public void guardaElUltimoEnvio() throws Exception {
        ServicioCorreoMemoria servicio = new ServicioCorreoMemoria();
        servicio.enviarCodigoVerificacion("u@ejemplo.invalid", "123456".toCharArray(),
                OperacionCodigoVerificacion.APROBAR_ORDEN);

        assertEquals(1, servicio.getEnvios());
        assertEquals("u@ejemplo.invalid", servicio.getUltimoDestinatario());
        assertArrayEquals("123456".toCharArray(), servicio.getUltimoCodigo());
        assertEquals(OperacionCodigoVerificacion.APROBAR_ORDEN, servicio.getUltimaOperacion());
    }

    @Test
    public void validaIgualQueLaImplementacionReal() throws Exception {
        ServicioCorreoMemoria servicio = new ServicioCorreoMemoria();
        try {
            servicio.enviarCodigoVerificacion("no-es-correo", "123456".toCharArray(),
                    OperacionCodigoVerificacion.INICIO_SESION);
            fail("Debía lanzar IllegalArgumentException");
        } catch (IllegalArgumentException esperado) {
            assertEquals(0, servicio.getEnvios());
            assertNull(servicio.getUltimoCodigo());
        }
    }

    @Test
    public void puedeSimularUnFallo() throws Exception {
        ServicioCorreoMemoria servicio = new ServicioCorreoMemoria();
        servicio.simularFallo(true);
        try {
            servicio.enviarCodigoVerificacion("u@ejemplo.invalid", "123456".toCharArray(),
                    OperacionCodigoVerificacion.INICIO_SESION);
            fail("Debía lanzar IOException");
        } catch (IOException esperado) {
            assertEquals(0, servicio.getEnvios());
        }
    }
}
