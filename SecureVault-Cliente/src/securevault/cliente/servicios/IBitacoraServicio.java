package securevault.cliente.servicios;

import java.util.List;
import securevault.cliente.modelos.ResultadoAuditoriaDTO;
import securevault.cliente.excepciones.ErrorBaseDatosException;
import securevault.cliente.excepciones.ErrorConexionException;
import securevault.cliente.excepciones.ErrorServicioException;
import securevault.cliente.modelos.RegistroBitacoraSeguridadDTO;

/**
 *
 * @author sebas
 */
public interface IBitacoraServicio {
    
    List<RegistroBitacoraSeguridadDTO> consultarBitacora(String tokenAcceso)
            throws ErrorBaseDatosException,
            ErrorConexionException,
            ErrorServicioException;

    ResultadoAuditoriaDTO ejecutarAuditoria(String tokenAcceso)
            throws ErrorBaseDatosException,
            ErrorConexionException,
            ErrorServicioException;
    
}
