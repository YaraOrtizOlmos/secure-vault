package securevault.serverproxy.server.modelos;

import java.time.Instant;
import java.util.Arrays;
import java.util.function.Supplier;
import org.junit.Test;
import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;

public class ModelosTest {

    private static final Instant FECHA = Instant.parse("2026-07-15T23:59:59.999Z");
    private static final byte[] HASH_SINTETICO = new byte[32];

    @Test
    public void protegeLosCincoArreglosDeOrdenEnAmbosSentidos() {
        byte[] monto = {0, 1};
        byte[] beneficiario = {0, 2};
        byte[] descripcion = {0, 3};
        byte[] firmaSolicitante = {0, 4};
        byte[] firmaAutorizador = {0, 5};
        Orden orden = new Orden(1, 2, 3, FECHA, FECHA, "A012", monto, beneficiario,
                descripcion, EstadoOrden.APROBADA, firmaSolicitante, firmaAutorizador);

        comprobarCopiaDefensiva(monto, orden::getMontoCifrado);
        comprobarCopiaDefensiva(beneficiario, orden::getBeneficiarioCifrado);
        comprobarCopiaDefensiva(descripcion, orden::getDescripcionCifrada);
        comprobarCopiaDefensiva(firmaSolicitante, orden::getFirmaSolicitante);
        comprobarCopiaDefensiva(firmaAutorizador, orden::getFirmaAutorizador);
    }

    @Test
    public void protegeElContenidoYElHashDeDocumentoEnAmbosSentidos() {
        byte[] archivo = {0, 5, 6};
        byte[] hash = HASH_SINTETICO.clone();
        DocumentoRespaldo documento = new DocumentoRespaldo(1, 2, "sintetico.pdf", archivo, hash, 5);

        comprobarCopiaDefensiva(archivo, documento::getArchivo);
        comprobarCopiaDefensiva(hash, documento::getHashDocumento);
    }

    @Test
    public void protegeLosHashesDelCodigoYDeLaBitacoraEnAmbosSentidos() {
        byte[] hashCodigo = HASH_SINTETICO.clone();
        byte[] hashOperacion = HASH_SINTETICO.clone();
        CodigoVerificacion codigo = codigo(hashCodigo);
        BitacoraSeguridad evento = new BitacoraSeguridad(1, 2, OperacionBitacora.CREACION, hashOperacion);

        comprobarCopiaDefensiva(hashCodigo, codigo::getCodigoHash);
        comprobarCopiaDefensiva(hashOperacion, evento::getHashOperacion);
    }

    @Test
    public void conservaValoresNulosRecuperados() {
        Orden orden = new Orden(1, 2, null, FECHA, null, "A012", null, null, null,
                EstadoOrden.PENDIENTE, null, null);
        DocumentoRespaldo documento = new DocumentoRespaldo(1, 2, "sintetico.pdf", null, null, 1);
        BitacoraSeguridad evento = new BitacoraSeguridad(1, 2, OperacionBitacora.CREACION, null);

        assertNull(orden.getIdAutorizador());
        assertNull(orden.getFechaEvaluacion());
        assertNull(orden.getMontoCifrado());
        assertNull(orden.getBeneficiarioCifrado());
        assertNull(orden.getDescripcionCifrada());
        assertNull(orden.getFirmaSolicitante());
        assertNull(orden.getFirmaAutorizador());
        assertNull(documento.getArchivo());
        assertNull(documento.getHashDocumento());
        assertNull(codigo(null).getCodigoHash());
        assertNull(evento.getHashOperacion());
    }

    @Test
    public void dejaLaEvidenciaInconsistenteDisponibleParaAuditoria() {
        byte[] firmaAutorizador = {4, 1};
        Orden orden = new Orden(1, 2, 3, FECHA, FECHA.minusMillis(1), "A012",
                null, null, null, EstadoOrden.PENDIENTE, null, firmaAutorizador);
        byte[] hashAlterado = {0, 4, 2};
        DocumentoRespaldo documento = new DocumentoRespaldo(1, 2, "inconsistente.pdf", null, hashAlterado, 1);

        assertEquals(EstadoOrden.PENDIENTE, orden.getEstado());
        assertEquals(Integer.valueOf(3), orden.getIdAutorizador());
        assertEquals(FECHA.minusMillis(1), orden.getFechaEvaluacion());
        assertArrayEquals(firmaAutorizador, orden.getFirmaAutorizador());
        assertArrayEquals(hashAlterado, documento.getHashDocumento());
    }

    @Test
    public void omiteInformacionSensibleEnRepresentacionesDeTexto() {
        String hashContrasenia = "hash-sintetico-sin-credencial";
        String correo = "fixture@example.invalid";
        Usuario usuario = new Usuario(1, new Rol(1, "SOLICITANTE"), "Persona ficticia",
                "fixture", hashContrasenia, correo, true);
        byte[] dato = {1, 3, 5, 7};
        Orden orden = new Orden(1, 2, null, FECHA, null, "A012", dato, dato, dato,
                EstadoOrden.PENDIENTE, dato, null);
        DocumentoRespaldo documento = new DocumentoRespaldo(1, 2, "sintetico.pdf", dato, HASH_SINTETICO, 1);
        BitacoraSeguridad evento = new BitacoraSeguridad(1, 2, OperacionBitacora.CREACION, HASH_SINTETICO);

        assertFalse(usuario.toString().contains(hashContrasenia));
        assertFalse(usuario.toString().contains(correo));
        assertFalse(orden.toString().contains(Arrays.toString(dato)));
        assertFalse(documento.toString().contains(Arrays.toString(dato)));
        for (Object modelo : Arrays.asList(documento, codigo(HASH_SINTETICO), evento)) {
            assertFalse(modelo.toString().contains(Arrays.toString(HASH_SINTETICO)));
        }
    }

    private static CodigoVerificacion codigo(byte[] hash) {
        return new CodigoVerificacion(1, 2, null, OperacionCodigoVerificacion.INICIO_SESION,
                hash, FECHA, FECHA.plusSeconds(180), 0, EstadoCodigoVerificacion.VIGENTE);
    }

    private static void comprobarCopiaDefensiva(byte[] entrada, Supplier<byte[]> obtener) {
        byte[] esperado = entrada.clone();
        entrada[0] = 127;
        byte[] salida = obtener.get();
        assertArrayEquals(esperado, salida);
        salida[0] = 126;
        assertArrayEquals(esperado, obtener.get());
    }
}
