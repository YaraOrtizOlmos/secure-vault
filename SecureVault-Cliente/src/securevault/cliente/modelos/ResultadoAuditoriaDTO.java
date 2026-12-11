package securevault.cliente.modelos;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.List;
import java.util.ArrayList;

/** Resultado global e individual por idOrden, obtenido en una misma ejecución. */
public final class ResultadoAuditoriaDTO {
    private final boolean integridadVerificada;
    private final Map<Integer, String> resultados;

    private final List<RegistroBitacoraSeguridadDTO> registros;

    public ResultadoAuditoriaDTO(boolean integridadVerificada, Map<Integer, String> resultados,
            List<RegistroBitacoraSeguridadDTO> registros) {
        this.integridadVerificada = integridadVerificada;
        this.resultados = Collections.unmodifiableMap(new LinkedHashMap<>(resultados));
        this.registros = Collections.unmodifiableList(new ArrayList<>(registros));
    }

    public boolean isIntegridadVerificada() {
        return integridadVerificada;
    }

    public List<RegistroBitacoraSeguridadDTO> getRegistros() {
        return registros;
    }

    public Map<Integer, String> getResultados() {
        return resultados;
    }
}
