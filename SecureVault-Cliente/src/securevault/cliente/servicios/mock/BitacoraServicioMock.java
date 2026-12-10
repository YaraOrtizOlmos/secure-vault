package securevault.cliente.servicios.mock;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import securevault.cliente.excepciones.ErrorBaseDatosException;
import securevault.cliente.excepciones.ErrorConexionException;
import securevault.cliente.excepciones.ErrorServicioException;
import securevault.cliente.modelos.RegistroBitacoraSeguridadDTO;
import securevault.cliente.seguridad.FirmaDigitalUtil;
import securevault.cliente.servicios.IBitacoraServicio;

public class BitacoraServicioMock implements IBitacoraServicio {

    private static final String ESTADO_SIN_VERIFICAR = "Sin verificar";
    private static final String ESTADO_VALIDO = "Válido";
    private static final String ESTADO_ALTERADO = "Alterado";

    private static final DateTimeFormatter FORMATO_FECHA =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")
                    .withZone(ZoneId.systemDefault());

    private static final List<RegistroBitacoraSeguridadDTO> REGISTROS =
            new ArrayList<>();
    private static boolean inicializado = false;

    public BitacoraServicioMock() {
        inicializarRegistrosPrueba();
    }

    @Override
    public List<RegistroBitacoraSeguridadDTO> consultarBitacora(
            String tokenAcceso)
            throws ErrorBaseDatosException,
            ErrorConexionException,
            ErrorServicioException {

        validarToken(tokenAcceso);
        List<RegistroBitacoraSeguridadDTO> copia = new ArrayList<>();
        for (RegistroBitacoraSeguridadDTO registro : REGISTROS) {
            copia.add(copiarRegistro(registro));
        }
        return copia;
    }

    @Override
    public boolean ejecutarAuditoria(String tokenAcceso)
            throws ErrorBaseDatosException,
            ErrorConexionException,
            ErrorServicioException {

        validarToken(tokenAcceso);
        if (REGISTROS.isEmpty()) {
            return true;
        }

        boolean integra = true;
        for (RegistroBitacoraSeguridadDTO registro : REGISTROS) {
            boolean hashValido = registro.getHashOperacion() != null
                    && registro.getHashOperacion().length == 32;
            if (hashValido) {
                registro.setEstado(ESTADO_VALIDO);
            } else {
                registro.setEstado(ESTADO_ALTERADO);
                integra = false;
            }
        }
        return integra;
    }

    private void inicializarRegistrosPrueba() {
        if (inicializado) {
            return;
        }
        inicializado = true;

        long ahora = System.currentTimeMillis();
        REGISTROS.add(crearRegistro(
                1,
                FORMATO_FECHA.format(Instant.ofEpochMilli(ahora - 7200000L)),
                "laurenciolo01",
                "RegistrarOrden",
                "Orden ORD-2026-0001 registrada",
                ESTADO_SIN_VERIFICAR,
                1,
                "ORD-2026-0001"));
        REGISTROS.add(crearRegistro(
                2,
                FORMATO_FECHA.format(Instant.ofEpochMilli(ahora - 3600000L)),
                "sebastianba01",
                "AprobarOrden",
                "Orden ORD-2026-0001 aprobada",
                ESTADO_SIN_VERIFICAR,
                1,
                "ORD-2026-0001"));
    }

    private RegistroBitacoraSeguridadDTO crearRegistro(
            int id,
            String fecha,
            String usuario,
            String operacion,
            String detalle,
            String estado,
            int idOrden,
            String folio) {

        RegistroBitacoraSeguridadDTO dto = new RegistroBitacoraSeguridadDTO(
                id, fecha, usuario, operacion, detalle, estado);
        dto.setIdOrden(idOrden);
        dto.setFolio(folio);

        String base = id + "|" + fecha + "|" + usuario + "|"
                + operacion + "|" + detalle + "|" + folio;
        try {
            dto.setHashOperacion(FirmaDigitalUtil.calcularSha256(
                    base.getBytes(StandardCharsets.UTF_8)));
        } catch (GeneralSecurityException ex) {
            dto.setHashOperacion(new byte[32]);
        }
        return dto;
    }

    private void validarToken(String tokenAcceso)
            throws ErrorConexionException {
        if (tokenAcceso == null || tokenAcceso.trim().isEmpty()) {
            throw new ErrorConexionException(
                    "No existe una sesión activa válida.");
        }
    }

    private RegistroBitacoraSeguridadDTO copiarRegistro(
            RegistroBitacoraSeguridadDTO origen) {
        RegistroBitacoraSeguridadDTO copia = new RegistroBitacoraSeguridadDTO(
                origen.getIdBitacora(),
                origen.getFecha(),
                origen.getUsuario(),
                origen.getOperacion(),
                origen.getDetalle(),
                origen.getEstado());
        copia.setIdOrden(origen.getIdOrden());
        copia.setFolio(origen.getFolio());
        if (origen.getHashOperacion() != null) {
            copia.setHashOperacion(origen.getHashOperacion().clone());
        }
        return copia;
    }
}