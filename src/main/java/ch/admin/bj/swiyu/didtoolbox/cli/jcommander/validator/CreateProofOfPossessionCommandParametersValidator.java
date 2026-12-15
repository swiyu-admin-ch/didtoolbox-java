package ch.admin.bj.swiyu.didtoolbox.cli.jcommander.validator;

import ch.admin.bj.swiyu.didtoolbox.cli.jcommander.CommandParameterNames;
import com.beust.jcommander.IParametersValidator;
import com.beust.jcommander.ParameterException;

import java.util.Map;

public class CreateProofOfPossessionCommandParametersValidator implements IParametersValidator {

    @Override
    public void validate(Map<String, Object> parameters) {
        // Allows help command while using incomplete arguments
        if (parameters.get(CommandParameterNames.PARAM_NAME_LONG_USAGE) != null || parameters.get(CommandParameterNames.PARAM_NAME_SHORT_USAGE) != null) {
            return;
        }
        validateAmbiguousParameters(parameters);
        CommandParametersValidator.validateBoundParameters(parameters);
    }

    private static void validateAmbiguousParameters(Map<String, Object> parameters) {
        var hasSigningKeyParams = CommandParametersValidator.isSigningKeyFileParamSupplied(parameters);
        var hasJksParams = CommandParametersValidator.isAnyOfJksParamsSupplied(parameters);
        var hasPrimusParams = CommandParametersValidator.isAnyOfPrimusParamsSupplied(parameters);

        if (hasSigningKeyParams && hasJksParams
                || hasJksParams && hasPrimusParams
                || hasSigningKeyParams && hasPrimusParams) {
            throw new ParameterException("The supplied sources of (signing/verifying) keys are ambiguous. Use one of the relevant options to supply keys");
        }

        if (!hasSigningKeyParams && !hasJksParams && !hasPrimusParams) {
            throw new ParameterException("At least one (signing/verifying) keys are expected.");
        }
    }
}
