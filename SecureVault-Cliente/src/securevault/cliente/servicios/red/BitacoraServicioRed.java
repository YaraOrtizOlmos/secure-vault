package securevault.cliente.servicios.red;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import securevault.cliente.excepciones.ErrorConexionException;
import securevault.cliente.excepciones.ErrorServicioException;
import securevault.cliente.modelos.RegistroBitacoraSeguridadDTO;
import securevault.cliente.modelos.ResultadoAuditoriaDTO;
import securevault.cliente.servicios.IBitacoraServicio;
import static securevault.cliente.servicios.red.ProtocoloServicio.*;

public class BitacoraServicioRed implements IBitacoraServicio {
    private final ProtocoloServicio protocolo;

    public BitacoraServicioRed() {
        this(new ClienteSocket()::enviarSolicitud);
    }

    BitacoraServicioRed(Transporte transporte) {
        protocolo = new ProtocoloServicio(transporte);
    }

    @Override
    public List<RegistroBitacoraSeguridadDTO> consultarBitacora(String token)
            throws ErrorConexionException, ErrorServicioException {
        JsonObject datos = protocolo.solicitar(Operacion.CONSULTAR_BITACORA,
                token, null, CodigosRespuesta.CONSULTA_EXITOSA);
        List<RegistroBitacoraSeguridadDTO> registros = new ArrayList<>();
        for (JsonElement elemento : arreglo(datos, "registros")) {
            JsonObject registro = objeto(elemento);
            RegistroBitacoraSeguridadDTO dto = new RegistroBitacoraSeguridadDTO(
                    id(registro, "idBitacora", false),
                    texto(registro, "fecha", true),
                    texto(registro, "usuario", true),
                    texto(registro, "operacion", false),
                    texto(registro, "detalle", false),
                    texto(registro, "estado", false));
            dto.setIdOrden(id(registro, "idOrden", false));
            dto.setFolio(texto(registro, "folio", true));
            dto.setHashOperacion(bytes(registro, "hashOperacion", true));
            registros.add(dto);
        }
        return registros;
    }

    @Override
    public ResultadoAuditoriaDTO ejecutarAuditoria(String token)
            throws ErrorConexionException, ErrorServicioException {
        JsonObject datos = protocolo.solicitar(Operacion.EJECUTAR_AUDITORIA,
                token, null, CodigosRespuesta.AUDITORIA_COMPLETADA);
        boolean integra = booleano(datos, "integridadVerificada");
        Map<Integer, String> resultados = new LinkedHashMap<>();
        boolean todosValidos = true;
        for (JsonElement elemento : arreglo(datos, "resultados")) {
            JsonObject resultado = objeto(elemento);
            int idOrden = id(resultado, "idOrden", false);
            String codigo = texto(resultado, "codigo", false);
            if (!CodigosRespuesta.INTEGRIDAD_VERIFICADA.equals(codigo)
                    && !CodigosRespuesta.ALTERACION_DETECTADA.equals(codigo)) {
                throw invalida();
            }
            if (resultados.put(idOrden, codigo) != null) {
                throw invalida();
            }
            todosValidos &= CodigosRespuesta.INTEGRIDAD_VERIFICADA.equals(codigo);
        }
        if (integra != todosValidos) {
            throw invalida();
        }
        return new ResultadoAuditoriaDTO(integra, resultados);
    }
}
